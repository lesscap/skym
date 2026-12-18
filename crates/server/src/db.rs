//! SQLite: opening, migrations, and the one timestamp format stored everywhere.

use anyhow::Context;
use rusqlite::Connection;
use std::path::Path;

/// Applied in order; `PRAGMA user_version` records how many have run.
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE hosts (
  id             TEXT PRIMARY KEY,
  facts_json     TEXT,
  facts_hash     TEXT,
  state_json     TEXT NOT NULL,
  errors_json    TEXT NOT NULL,
  last_report_ts TEXT NOT NULL,
  last_seen      TEXT NOT NULL
);
CREATE TABLE workloads (
  host        TEXT NOT NULL,
  project     TEXT NOT NULL,
  service     TEXT NOT NULL,
  facts_json  TEXT,
  facts_hash  TEXT,
  agent_version TEXT,
  state_json  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  archived_at TEXT,
  PRIMARY KEY (host, project, service)
) WITHOUT ROWID;
CREATE TABLE disk_samples (
  host        TEXT NOT NULL,
  path        TEXT NOT NULL,
  ts          TEXT NOT NULL,
  used_bytes  INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL,
  PRIMARY KEY (host, path, ts)
) WITHOUT ROWID;
CREATE TABLE events (
  id        INTEGER PRIMARY KEY,
  host      TEXT NOT NULL,
  subject   TEXT NOT NULL,
  ts        TEXT NOT NULL,
  kind      TEXT NOT NULL,
  kind_json TEXT NOT NULL,
  UNIQUE (subject, ts, kind)
);
CREATE INDEX events_host_ts ON events (host, ts);
CREATE TABLE incidents (
  id             INTEGER PRIMARY KEY,
  host           TEXT,
  subject        TEXT NOT NULL,
  code           TEXT NOT NULL,
  state          TEXT NOT NULL,
  severity       TEXT NOT NULL,
  peak_severity  TEXT NOT NULL,
  detail         TEXT NOT NULL,
  match_streak   INTEGER NOT NULL,
  clear_streak   INTEGER NOT NULL,
  first_match_at TEXT NOT NULL,
  opened_at      TEXT,
  last_seen      TEXT NOT NULL,
  resolved_at    TEXT,
  CHECK ((state = 'pending'  AND opened_at IS NULL     AND resolved_at IS NULL)
      OR (state = 'open'     AND opened_at IS NOT NULL AND resolved_at IS NULL)
      OR (state = 'resolved' AND opened_at IS NOT NULL AND resolved_at IS NOT NULL))
);
CREATE UNIQUE INDEX incidents_active ON incidents (subject, code) WHERE state <> 'resolved';
CREATE INDEX incidents_host ON incidents (host, state);
CREATE INDEX incidents_resolved ON incidents (subject, code, resolved_at) WHERE state = 'resolved';
CREATE TABLE incident_log (
  incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
  ts          TEXT NOT NULL,
  change      TEXT NOT NULL CHECK (change IN ('opened', 'reopened', 'resolved', 'severity')),
  severity    TEXT NOT NULL,
  detail      TEXT NOT NULL
);
CREATE INDEX incident_log_ts ON incident_log (ts);
CREATE INDEX incident_log_incident ON incident_log (incident_id);
CREATE TABLE exception_groups (
  host          TEXT NOT NULL,
  project       TEXT NOT NULL,
  service       TEXT NOT NULL,
  class         TEXT NOT NULL,
  component     TEXT NOT NULL,
  code          TEXT NOT NULL,
  report_ts     TEXT NOT NULL,
  count         INTEGER NOT NULL,
  final_count   INTEGER NOT NULL,
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  biz_keys_json TEXT NOT NULL,
  sample_json   TEXT
);
CREATE INDEX exception_groups_host ON exception_groups (host, report_ts);
"#,
    // When skym first heard from each host; existing hosts: the oldest thing stored about them.
    r#"
ALTER TABLE hosts ADD COLUMN first_seen TEXT;
UPDATE hosts SET first_seen = MIN(last_seen,
  COALESCE((SELECT MIN(ts) FROM disk_samples WHERE host = hosts.id), last_seen),
  COALESCE((SELECT MIN(first_match_at) FROM incidents WHERE host = hosts.id), last_seen),
  COALESCE((SELECT MIN(ts) FROM events WHERE host = hosts.id), last_seen));
"#,
    // The latest probe of each configured endpoint; the incident log keeps the history.
    r#"
CREATE TABLE probes (
  url            TEXT PRIMARY KEY,
  first_seen     TEXT NOT NULL,
  at             TEXT NOT NULL,
  status         INTEGER,
  error          TEXT,
  latency_ms     INTEGER NOT NULL,
  cert_not_after TEXT,
  CHECK ((status IS NULL) <> (error IS NULL))
);
"#,
    // The address each host last reported from, as the server saw it; and indexes for
    // reading every host's recent deployments and exceptions at once.
    r#"
ALTER TABLE hosts ADD COLUMN remote_addr TEXT;
CREATE INDEX exception_groups_ts ON exception_groups (report_ts);
CREATE INDEX events_kind_ts ON events (kind, ts);
"#,
    // The latest push heartbeat of each configured periodic job; incident_log keeps the history.
    r#"
CREATE TABLE jobs (
  id             TEXT PRIMARY KEY,
  first_seen     TEXT NOT NULL,
  last_ok_at     TEXT,
  last_fail_at   TEXT,
  last_exit_code INTEGER,
  last_error     TEXT,
  last_output    TEXT
);
"#,
];

pub fn open(path: &Path) -> anyhow::Result<Connection> {
    let mut conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    prepare(&mut conn)?;
    Ok(conn)
}

pub fn open_in_memory() -> anyhow::Result<Connection> {
    let mut conn = Connection::open_in_memory()?;
    prepare(&mut conn)?;
    Ok(conn)
}

fn prepare(conn: &mut Connection) -> anyhow::Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let applied: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(applied as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql).with_context(|| format!("migration {}", i + 1))?;
        tx.pragma_update(None, "user_version", i as i64 + 1)?;
        tx.commit()?;
    }
    Ok(())
}

/// Whole seconds, `…Z`: text order equals time order.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_apply_once() {
        let conn = open_in_memory().unwrap();
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version as usize, MIGRATIONS.len());
    }

    #[test]
    fn hosts_known_before_first_seen_existed_date_from_the_oldest_record() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATIONS[0]).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute_batch(
            "INSERT INTO hosts (id, state_json, errors_json, last_report_ts, last_seen) VALUES
               ('x', '{}', '[]', '2026-10-03T05:00:00Z', '2026-10-03T05:00:00Z'),
               ('y', '{}', '[]', '2026-10-03T05:00:00Z', '2026-10-03T05:00:00Z');
             INSERT INTO disk_samples VALUES ('x', '/', '2026-10-03T03:30:00Z', 1, 2),
                                             ('x', '/', '2026-10-03T04:30:00Z', 1, 2);
             INSERT INTO events (host, subject, ts, kind, kind_json)
               VALUES ('y', 'host:y', '2026-09-20T00:00:00Z', 'restarted', '{}');",
        )
        .unwrap();
        prepare(&mut conn).unwrap();
        let first = |id: &str| -> String {
            conn.query_row("SELECT first_seen FROM hosts WHERE id = ?1", [id], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(
            (first("x"), first("y")),
            ("2026-10-03T03:30:00Z".into(), "2026-09-20T00:00:00Z".into())
        );
    }
}
