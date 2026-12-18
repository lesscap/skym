//! Findings → incidents, for one scope. Ingest evaluates a host's own subjects; the
//! heartbeat task evaluates `HEARTBEAT_LOST`; the probe task evaluates endpoints. None of
//! them resolves another's incidents.

use crate::config::{Endpoint, JobConfig};
use crate::findings;
use crate::lifecycle::{self, Incident};
use crate::probe::Probe;
use crate::store::jobs::JobRow;
use crate::store::{hosts, incidents, jobs, probes};
use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;
use skym_core::rules::{Finding, IncidentCode, rule};
use skym_core::subject::{HostId, Subject};
use std::collections::{BTreeMap, BTreeSet};

/// Runs the lifecycle for each `(subject, code)` with a finding or an active incident.
/// Subjects the pass did not observe keep their incidents (their new findings still count).
pub fn apply(
    c: &Connection,
    found: &[Finding],
    active: &[Incident],
    observed: impl Fn(&Subject, IncidentCode) -> bool,
    now: Timestamp,
) -> rusqlite::Result<()> {
    let keys: BTreeSet<(&Subject, IncidentCode)> = found
        .iter()
        .map(|f| (&f.subject, f.code))
        .chain(active.iter().map(|i| (&i.subject, i.code)))
        .collect();
    for (subject, code) in keys {
        let finding = found.iter().find(|f| f.subject == *subject && f.code == code);
        if finding.is_none() && !observed(subject, code) {
            continue; // not seen this time: unknown, not recovered
        }
        let current = active.iter().find(|i| i.subject == *subject && i.code == code);
        let reopenable = incidents::latest_resolved(c, subject, code)?;
        let host = subject.host().cloned();
        let t =
            lifecycle::next(rule(code), current, reopenable.as_ref(), finding, host.as_ref(), now);
        incidents::apply(c, &t, now)?;
    }
    Ok(())
}

/// One heartbeat evaluation over the configured hosts.
pub fn heartbeat_once(
    conn: &mut Connection,
    configured: &[HostId],
    started: Timestamp,
    interval: SignedDuration,
    now: Timestamp,
) -> anyhow::Result<()> {
    let tx = conn.transaction()?;
    let seen: BTreeMap<HostId, Timestamp> =
        hosts::all(&tx)?.into_iter().map(|h| (h.id, h.last_seen)).collect();
    let list: Vec<(HostId, Option<Timestamp>)> =
        configured.iter().map(|h| (h.clone(), seen.get(h).copied())).collect();
    let found = findings::heartbeat(&list, started, interval, now);
    let active = incidents::active_with_code(&tx, IncidentCode::HeartbeatLost)?;
    let observed = |s: &Subject, _| {
        let seen = s.host().and_then(|h| seen.get(h).copied());
        !findings::in_grace(seen, started, interval, now)
    };
    apply(&tx, &found, &active, observed, now)?;
    tx.commit()?;
    Ok(())
}

/// One probe pass over the configured endpoints; `probed` may miss some (not seen this pass).
/// Incidents of endpoints no longer configured are retired. A certificate is only judged when
/// the endpoint answered.
pub fn probes_once(
    conn: &mut Connection,
    configured: &[Endpoint],
    probed: &[(Endpoint, Probe)],
    now: Timestamp,
) -> anyhow::Result<()> {
    let tx = conn.transaction()?;
    let probed: BTreeMap<Subject, (&Endpoint, &Probe)> =
        probed.iter().map(|(e, p)| (Subject::Endpoint(e.url.clone()), (e, p))).collect();
    for (e, p) in probed.values() {
        probes::save(&tx, &e.url, p)?;
    }
    let urls: Vec<&str> = configured.iter().map(|e| e.url.as_str()).collect();
    probes::prune(&tx, &urls)?;
    let (active, gone): (Vec<Incident>, Vec<Incident>) = incidents::active_endpoints(&tx)?
        .into_iter()
        .partition(|i| matches!(&i.subject, Subject::Endpoint(u) if urls.contains(&u.as_str())));
    for i in &gone {
        incidents::apply(&tx, &lifecycle::retire(i, now), now)?;
    }
    let found: Vec<Finding> =
        probed.values().flat_map(|(e, p)| findings::endpoint(&e.url, &e.expect, p)).collect();
    let observed = |s: &Subject, code| {
        probed.get(s).is_some_and(|(_, p)| code != IncidentCode::CertExpiring || p.response.is_ok())
    };
    apply(&tx, &found, &active, observed, now)?;
    tx.commit()?;
    Ok(())
}

/// At most 2 KiB of UTF-8 diagnostic output kept from a job ping.
const MAX_JOB_OUTPUT_BYTES: usize = 2048;

pub struct PingOutcome {
    pub ok: bool,
    pub error: Option<String>,
}

/// Records one push heartbeat for `cfg` and immediately updates its incidents.
/// A successful ping clears both `JOB_FAILED` and `JOB_MISSED`; a failed ping opens
/// `JOB_FAILED` without moving `last_ok_at` or clearing `JOB_MISSED`.
pub fn job_ping(
    conn: &mut Connection,
    cfg: &JobConfig,
    exit_code: i32,
    explicit_fail: bool,
    body: &[u8],
    now: Timestamp,
) -> anyhow::Result<PingOutcome> {
    let output = clip_output(body);
    let assert_err =
        if !explicit_fail && exit_code == 0 { findings::job_check(cfg, body) } else { None };
    let failed = explicit_fail || exit_code != 0 || assert_err.is_some();
    let subject = Subject::Job(cfg.id.clone());

    let tx = conn.transaction()?;
    let active = incidents::active_for(&tx, &subject)?;
    let outcome = if !failed {
        jobs::record_ok(&tx, &cfg.id, now, output.as_deref())?;
        apply(&tx, &[], &active, |_, _| true, now)?;
        PingOutcome { ok: true, error: None }
    } else {
        let (error, detail) = findings::job_failed_detail(
            exit_code,
            explicit_fail,
            assert_err.as_deref(),
            output.as_deref(),
        );
        jobs::record_fail(&tx, &cfg.id, now, exit_code, &error, output.as_deref())?;
        let found =
            [Finding { subject, code: IncidentCode::JobFailed, severity: cfg.severity, detail }];
        apply(&tx, &found, &active, |_, code| code == IncidentCode::JobFailed, now)?;
        PingOutcome { ok: false, error: Some(error) }
    };
    tx.commit()?;
    Ok(outcome)
}

/// One overdue evaluation over all configured periodic jobs. Retires jobs removed from the
/// configuration and touches only `JOB_MISSED` (`JOB_FAILED` stays until a succeeding ping).
pub fn jobs_once(
    conn: &mut Connection,
    configured: &[JobConfig],
    now: Timestamp,
) -> anyhow::Result<()> {
    let tx = conn.transaction()?;
    for j in configured {
        jobs::ensure(&tx, &j.id, now)?;
    }
    let ids: Vec<&str> = configured.iter().map(|j| j.id.as_str()).collect();
    jobs::prune(&tx, &ids)?;
    let (active, gone): (Vec<Incident>, Vec<Incident>) = incidents::active_jobs(&tx)?
        .into_iter()
        .partition(|i| matches!(&i.subject, Subject::Job(id) if ids.contains(&id.as_str())));
    for i in &gone {
        incidents::apply(&tx, &lifecycle::retire(i, now), now)?;
    }
    let rows: BTreeMap<String, JobRow> =
        jobs::all(&tx)?.into_iter().map(|r| (r.id.clone(), r)).collect();
    let found: Vec<Finding> =
        configured.iter().filter_map(|j| findings::job_missed(j, rows.get(&j.id)?, now)).collect();
    apply(&tx, &found, &active, |_, code| code == IncidentCode::JobMissed, now)?;
    tx.commit()?;
    Ok(())
}

fn clip_output(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Redact before truncating so a secret straddling the cut is never left exposed.
    let redacted = skym_core::redact::redact(trimmed);
    if redacted.len() <= MAX_JOB_OUTPUT_BYTES {
        return Some(redacted);
    }
    let mut end = MAX_JOB_OUTPUT_BYTES;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    Some(redacted[..end].to_string())
}
