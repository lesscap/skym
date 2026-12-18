//! The latest push heartbeat of each configured periodic job.

use super::{parsed, ts};
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug, PartialEq)]
pub struct JobRow {
    pub id: String,
    pub first_seen: Timestamp,
    pub last_ok_at: Option<Timestamp>,
    pub last_fail_at: Option<Timestamp>,
    pub last_exit_code: Option<i32>,
    pub last_error: Option<String>,
    pub last_output: Option<String>,
}

const COLUMNS: &str =
    "id, first_seen, last_ok_at, last_fail_at, last_exit_code, last_error, last_output";

fn row(r: &rusqlite::Row) -> rusqlite::Result<JobRow> {
    Ok(JobRow {
        id: r.get(0)?,
        first_seen: parsed(r.get(1)?)?,
        last_ok_at: r.get::<_, Option<String>>(2)?.map(parsed).transpose()?,
        last_fail_at: r.get::<_, Option<String>>(3)?.map(parsed).transpose()?,
        last_exit_code: r.get(4)?,
        last_error: r.get(5)?,
        last_output: r.get(6)?,
    })
}

/// Ensures every configured job has a row dated from when skym first watched it.
pub fn ensure(c: &Connection, id: &str, now: Timestamp) -> rusqlite::Result<()> {
    c.execute("INSERT OR IGNORE INTO jobs (id, first_seen) VALUES (?1, ?2)", params![id, ts(now)])
        .map(drop)
}

pub fn record_ok(
    c: &Connection,
    id: &str,
    now: Timestamp,
    output: Option<&str>,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO jobs (id, first_seen, last_ok_at, last_exit_code, last_error, last_output)
         VALUES (?1, ?2, ?2, 0, NULL, ?3)
         ON CONFLICT (id) DO UPDATE SET
           last_ok_at = ?2, last_exit_code = 0, last_error = NULL, last_output = ?3",
        params![id, ts(now), output],
    )
    .map(drop)
}

/// Records a failed run without moving `last_ok_at`: a failure must not reset the overdue timer.
pub fn record_fail(
    c: &Connection,
    id: &str,
    now: Timestamp,
    exit_code: i32,
    error: &str,
    output: Option<&str>,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO jobs (id, first_seen, last_fail_at, last_exit_code, last_error, last_output)
         VALUES (?1, ?2, ?2, ?3, ?4, ?5)
         ON CONFLICT (id) DO UPDATE SET
           last_fail_at = ?2, last_exit_code = ?3, last_error = ?4, last_output = ?5",
        params![id, ts(now), exit_code, error, output],
    )
    .map(drop)
}

pub fn get(c: &Connection, id: &str) -> rusqlite::Result<Option<JobRow>> {
    c.query_row(&format!("SELECT {COLUMNS} FROM jobs WHERE id = ?1"), [id], row).optional()
}

pub fn all(c: &Connection) -> rusqlite::Result<Vec<JobRow>> {
    c.prepare(&format!("SELECT {COLUMNS} FROM jobs ORDER BY id"))?.query_map([], row)?.collect()
}

/// Forgets jobs no longer configured.
pub fn prune(c: &Connection, configured: &[&str]) -> rusqlite::Result<()> {
    let ids = serde_json::to_string(configured).expect("serializable");
    c.execute("DELETE FROM jobs WHERE id NOT IN (SELECT value FROM json_each(?1))", [ids])?;
    Ok(())
}
