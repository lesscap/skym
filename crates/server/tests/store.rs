//! Ingest, heartbeat and maintenance at chosen times, against an in-memory database.

mod common;

use common::{app_config as app, down};
use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;
use skym_core::model::{ExceptionClass, ExceptionGroup, LocalEvent};
use skym_core::report::Report;
use skym_core::rules::IncidentCode;
use skym_server::config::AppConfig;
use skym_server::evaluate::heartbeat_once;
use skym_server::ingest::{IngestError, Outcome, ingest};
use skym_server::lifecycle::{Change, State};
use skym_server::store::{history, hosts, incidents};
use skym_server::{db, tasks};

fn t0() -> Timestamp {
    "2026-10-01T12:00:00Z".parse().unwrap()
}

fn mins(m: i64) -> SignedDuration {
    SignedDuration::from_mins(m)
}

fn report(ts: Timestamp) -> Report {
    let mut r: Report = skym_core::fixtures::full_report();
    r.ts = ts;
    r.exceptions.clear();
    r
}

fn send(c: &mut Connection, r: &Report, now: Timestamp) -> Result<Outcome, IngestError> {
    send_with(c, &[], r, now)
}

fn send_with(
    c: &mut Connection,
    apps: &[AppConfig],
    r: &Report,
    now: Timestamp,
) -> Result<Outcome, IngestError> {
    ingest(c, "x", None, apps, &serde_json::to_vec(r).unwrap(), now)
}

fn open_codes(c: &Connection) -> Vec<(String, IncidentCode)> {
    let mut found: Vec<_> = incidents::active_for_host(c, "x")
        .unwrap()
        .into_iter()
        .filter(|i| i.state == State::Open)
        .map(|i| (i.subject.to_string(), i.code))
        .collect();
    found.sort();
    found
}

fn beat(c: &mut Connection, now: Timestamp) -> Vec<IncidentCode> {
    heartbeat_once(c, &["x".into()], t0() - mins(60), SignedDuration::from_secs(60), now).unwrap();
    incidents::active_with_code(c, IncidentCode::HeartbeatLost)
        .unwrap()
        .into_iter()
        .map(|i| i.code)
        .collect()
}

#[test]
fn a_replayed_report_still_proves_the_host_alive() {
    let mut c = db::open_in_memory().unwrap();
    assert_eq!(send(&mut c, &report(t0()), t0()).unwrap(), Outcome::Accepted);
    assert_eq!(send(&mut c, &report(t0()), t0() + mins(10)).unwrap(), Outcome::Duplicate);
    assert!(beat(&mut c, t0() + mins(12)).is_empty(), "seen 2 minutes ago");
    assert_eq!(beat(&mut c, t0() + mins(14)), [IncidentCode::HeartbeatLost]);
}

#[test]
fn a_host_is_first_seen_with_its_first_report() {
    let mut c = db::open_in_memory().unwrap();
    send(&mut c, &report(t0()), t0()).unwrap();
    send(&mut c, &report(t0() + mins(1)), t0() + mins(1)).unwrap();
    let row = hosts::get(&c, "x").unwrap().unwrap();
    assert_eq!((row.first_seen, row.last_seen), (t0(), t0() + mins(1)));
}

#[test]
fn reports_may_run_ten_minutes_ahead_and_no_more() {
    let mut c = db::open_in_memory().unwrap();
    assert!(send(&mut c, &report(t0() + mins(10)), t0()).is_ok());
    let ahead =
        send(&mut c, &report(t0() + mins(10) + SignedDuration::from_secs(1)), t0() - mins(1));
    assert!(matches!(ahead, Err(IngestError::Invalid(_))));
    let week = mins(60 * 24 * 7);
    let ancient = send(&mut db::open_in_memory().unwrap(), &report(t0() - week - mins(1)), t0());
    assert!(matches!(ancient, Err(IngestError::Invalid(_))), "older than a week");
    assert!(send(&mut db::open_in_memory().unwrap(), &report(t0() - week), t0()).is_ok());
}

#[test]
fn oom_kills_count_for_an_hour() {
    let mut c = db::open_in_memory().unwrap();
    let mut r = report(t0());
    r.local_events = vec![LocalEvent::OomKilled { ts: t0() - mins(90), workload: None }];
    send(&mut c, &r, t0()).unwrap();
    assert!(open_codes(&c).is_empty(), "90 minutes ago is outside the window");
    let mut r = report(t0() + mins(1));
    r.local_events = vec![LocalEvent::OomKilled { ts: t0() - mins(30), workload: None }];
    send(&mut c, &r, t0() + mins(1)).unwrap();
    assert_eq!(open_codes(&c), [("host:x".to_string(), IncidentCode::OomKilled)]);
}

fn failures(r: &Report, final_count: u32) -> ExceptionGroup {
    ExceptionGroup {
        workload: r.workloads[0].key.clone(),
        class: ExceptionClass::Application,
        component: "jobs".into(),
        code: "TIMEOUT".into(),
        count: final_count,
        final_count,
        first_seen: r.ts,
        last_seen: r.ts,
        biz_keys: vec![],
        sample: None,
    }
}

#[test]
fn exceptions_add_up_over_fifteen_minutes() {
    for (gap, alarmed) in [(20, false), (10, true)] {
        let mut c = db::open_in_memory().unwrap();
        let mut early = report(t0() - mins(gap));
        early.exceptions = vec![failures(&early, 3)];
        send(&mut c, &early, t0() - mins(gap)).unwrap();
        let mut late = report(t0());
        late.exceptions = vec![failures(&late, 3)];
        send(&mut c, &late, t0()).unwrap();
        let open = open_codes(&c).iter().any(|(_, code)| *code == IncidentCode::AppExceptions);
        assert_eq!(open, alarmed, "3 + 3 failures {gap} minutes apart");
    }
}

#[test]
fn disk_growth_is_projected_from_reported_usage() {
    let mut c = db::open_in_memory().unwrap();
    for i in 0..37 {
        let mut r = report(t0() + mins(10 * i));
        let m = &mut r.host_state.mounts[0];
        (m.total_bytes, m.used_bytes) =
            (100_000_000_000, 10_000_000_000 + 10_000_000 * 60 * 10 * i as u64);
        send(&mut c, &r, r.ts).unwrap();
    }
    let disk = incidents::active_for_host(&c, "x")
        .unwrap()
        .into_iter()
        .find(|i| i.code == IncidentCode::DiskFilling);
    let disk = disk.expect("10 MB/s fills the rest within a day");
    assert!(disk.detail.contains("full in"), "{}", disk.detail);
}

#[test]
fn a_stopped_workload_says_when_it_stopped() {
    let mut c = db::open_in_memory().unwrap();
    let stopped_at = t0() - SignedDuration::from_hours(24 * 360);
    for m in [0, 1] {
        let mut r = down(report(t0() + mins(m)), 0);
        r.workloads[0].state.state_since = Some(stopped_at);
        send(&mut c, &r, t0() + mins(m)).unwrap();
    }
    let stored = hosts::all_workloads(&c).unwrap();
    let since: Vec<_> = stored.iter().filter_map(|w| w.state.stopped_since()).collect();
    assert_eq!(since, [stopped_at]);
}

#[test]
fn a_failed_source_hides_only_what_it_did_not_report() {
    let mut c = db::open_in_memory().unwrap();
    for m in [0, 1] {
        send(&mut c, &down(down(report(t0() + mins(m)), 0), 1), t0() + mins(m)).unwrap();
    }
    assert_eq!(open_codes(&c).len(), 2);
    for m in [2, 3] {
        let mut partial = report(t0() + mins(m));
        partial.workloads.truncate(1); // the first workload, running again
        partial.errors = vec!["docker: inspect timed out".into()];
        send(&mut c, &partial, t0() + mins(m)).unwrap();
    }
    assert_eq!(open_codes(&c), [("workload:x/pg/main".to_string(), IncidentCode::WorkloadDown)]);
}

#[test]
fn maintenance_archives_gone_workloads_and_applies_retention() {
    let mut c = db::open_in_memory().unwrap();
    let mut r = down(report(t0()), 0);
    r.local_events = vec![LocalEvent::OomKilled { ts: t0(), workload: None }];
    for m in [0, 1] {
        r.ts = t0() + mins(m);
        send(&mut c, &r, r.ts).unwrap();
    }
    tasks::maintain(&mut c, t0() + mins(60 * 24 * 6)).unwrap();
    assert_eq!(hosts::workloads(&c, "x").unwrap().len(), 3, "six days: kept");
    tasks::maintain(&mut c, t0() + mins(60 * 24 * 8)).unwrap();
    assert!(hosts::workloads(&c, "x").unwrap().is_empty(), "eight days: archived");
    assert!(
        open_codes(&c).iter().all(|(s, _)| !s.starts_with("workload:")),
        "their incidents closed"
    );
    let closed = incidents::changes(&c, "x", None, &[], Timestamp::UNIX_EPOCH, 10).unwrap();
    assert_eq!(closed[0].change, Change::Resolved, "and the timeline says so");
    assert!(
        hosts::disk_samples(&c, "x", "/", Timestamp::UNIX_EPOCH).unwrap().is_empty(),
        "samples kept 7 days"
    );
    assert!(
        !history::events(&c, "x", None, Timestamp::UNIX_EPOCH, 10).unwrap().is_empty(),
        "events kept 90 days"
    );
    // Resolved on day 8 by archiving; 90 days later it goes.
    tasks::maintain(&mut c, t0() + mins(60 * 24 * 99)).unwrap();
    assert!(history::events(&c, "x", None, Timestamp::UNIX_EPOCH, 10).unwrap().is_empty());
    assert!(hosts::archived(&c).unwrap().is_empty(), "archived workloads kept 90 days");
    let resolved = incidents::listed(&c, false, None, None, Timestamp::UNIX_EPOCH, 10).unwrap();
    assert!(resolved.is_empty(), "resolved incidents kept 90 days");
}

fn disk(ts: Timestamp, percent: u64) -> Report {
    let mut r = report(ts);
    let m = &mut r.host_state.mounts[0];
    (m.total_bytes, m.used_bytes) = (100, percent);
    r
}

#[test]
fn an_open_disk_incident_holds_above_the_resolve_threshold() {
    let mut c = db::open_in_memory().unwrap();
    send(&mut c, &disk(t0(), 90), t0()).unwrap();
    send(&mut c, &disk(t0() + mins(1), 84), t0() + mins(1)).unwrap();
    assert_eq!(
        open_codes(&c),
        [("mount:x:/".to_string(), IncidentCode::DiskFilling)],
        "84% is above 82%"
    );
    let mut partial = disk(t0() + mins(2), 50);
    partial.errors = vec!["docker: unavailable".into()];
    send(&mut c, &partial, t0() + mins(2)).unwrap();
    assert!(open_codes(&c).is_empty(), "a reported mount resolves despite another source failing");
}

#[test]
fn a_recurrence_within_half_an_hour_reopens_the_same_incident() {
    let mut c = db::open_in_memory().unwrap();
    let at = |m| t0() + mins(m);
    for (m, percent) in [(0, 90), (1, 50), (10, 90)] {
        send(&mut c, &disk(at(m), percent), at(m)).unwrap();
    }
    assert_eq!(
        incidents::listed(&c, true, None, None, Timestamp::UNIX_EPOCH, 10).unwrap().len(),
        1
    );
    assert!(
        incidents::listed(&c, false, None, None, Timestamp::UNIX_EPOCH, 10).unwrap().is_empty(),
        "no second row"
    );
    let changes: Vec<Change> = incidents::changes(&c, "x", None, &[], Timestamp::UNIX_EPOCH, 10)
        .unwrap()
        .into_iter()
        .map(|l| l.change)
        .collect();
    assert_eq!(changes, [Change::Reopened, Change::Resolved, Change::Opened], "newest first");
}

#[test]
fn a_server_restart_neither_confirms_nor_clears_a_lost_heartbeat() {
    let mut c = db::open_in_memory().unwrap();
    send(&mut c, &report(t0()), t0()).unwrap();
    assert_eq!(beat(&mut c, t0() + mins(10)), [IncidentCode::HeartbeatLost]);
    let restarted = t0() + mins(20);
    let after = |c: &mut Connection, now| {
        heartbeat_once(c, &["x".into()], restarted, SignedDuration::from_secs(60), now).unwrap();
        incidents::active_with_code(c, IncidentCode::HeartbeatLost).unwrap().len()
    };
    assert_eq!(after(&mut c, restarted + mins(1)), 1, "still open during the grace period");
    assert_eq!(after(&mut c, restarted + mins(4)), 1, "and after it");
    let log = incidents::changes(&c, "x", None, &[], Timestamp::UNIX_EPOCH, 10).unwrap();
    assert_eq!(log.len(), 1, "no false resolve and reopen");
}

#[test]
fn a_failed_source_still_reports_new_problems() {
    let mut c = db::open_in_memory().unwrap();
    let mut r = report(t0());
    let key = r.workloads[0].key.clone();
    r.workloads.clear();
    r.errors = vec!["docker: unavailable".into()];
    r.local_events = vec![LocalEvent::OomKilled { ts: t0(), workload: Some(key) }];
    send(&mut c, &r, t0()).unwrap();
    assert_eq!(open_codes(&c), [("workload:x/captain/api".to_string(), IncidentCode::OomKilled)]);
}

#[test]
fn a_class_from_a_newer_agent_does_not_block_the_host() {
    let mut c = db::open_in_memory().unwrap();
    let mut r = report(t0());
    let mut group = failures(&r, 1);
    group.class = ExceptionClass::Unknown;
    r.exceptions = vec![group];
    assert_eq!(send(&mut c, &r, t0()).unwrap(), Outcome::Accepted);
    assert_eq!(send(&mut c, &report(t0() + mins(1)), t0() + mins(1)).unwrap(), Outcome::Accepted);
    let window = (t0() - mins(5), t0() + mins(5));
    assert_eq!(
        history::exceptions(&c, "x", window, None, None).unwrap()[0].class,
        ExceptionClass::Unknown
    );
}

#[test]
fn a_failed_source_does_not_clear_unbounded_logs() {
    let mut c = db::open_in_memory().unwrap();
    let unbounded = |ts: Timestamp| {
        let mut r = report(ts);
        r.workloads[0].facts.as_mut().unwrap().log_max_size = None;
        r
    };
    send(&mut c, &unbounded(t0()), t0()).unwrap();
    let host_logs = ("host:x".to_string(), IncidentCode::LogUnbounded);
    assert!(open_codes(&c).contains(&host_logs));
    let mut partial = report(t0() + mins(1));
    partial.workloads.clear();
    partial.errors = vec!["docker: connection refused".into()];
    send(&mut c, &partial, t0() + mins(1)).unwrap();
    assert!(open_codes(&c).contains(&host_logs), "unknown, not recovered");
    send(&mut c, &report(t0() + mins(2)), t0() + mins(2)).unwrap();
    assert!(!open_codes(&c).contains(&host_logs), "every container bounded again");
}

fn missing(c: &Connection) -> Vec<(String, State, skym_core::rules::Severity)> {
    incidents::active_with_code(c, IncidentCode::AppMissing)
        .unwrap()
        .into_iter()
        .map(|i| (i.subject.to_string(), i.state, i.severity))
        .collect()
}

/// A report whose agent listed every container.
fn listed(mut r: Report) -> Report {
    r.containers_listed = true;
    r
}

#[test]
fn a_configured_app_with_nothing_running_goes_missing_and_comes_back() {
    use skym_core::rules::Severity::{Critical, Warn};
    let mut c = db::open_in_memory().unwrap();
    let apps = [
        app("x/captain", Some("prod")),
        app("x/shop", Some("prod")),
        app("x/old", None),
        app("x/_systemd/nginx", Some("prod")),
    ];
    let at = |m| t0() + mins(m);
    send_with(&mut c, &apps, &report(at(0)), at(0)).unwrap();
    send_with(&mut c, &apps, &report(at(1)), at(1)).unwrap();
    assert!(missing(&c).is_empty(), "an agent that does not say it listed everything");
    send_with(&mut c, &apps, &listed(report(at(2))), at(2)).unwrap();
    send_with(&mut c, &apps, &listed(report(at(3))), at(3)).unwrap();
    assert_eq!(
        missing(&c),
        [("app:x/old".into(), State::Open, Warn), ("app:x/shop".into(), State::Open, Critical)],
        "two complete listings without them; captain runs; a unit is never missing"
    );

    let mut hung = report(at(4)); // a container that did not answer `inspect` is left out
    hung.workloads.retain(|w| w.key.project != "captain");
    hung.errors = vec!["inspect 3f2a9c1d0b7e: Docker did not answer within 5s".into()];
    send_with(&mut c, &apps, &hung, at(4)).unwrap();
    send_with(&mut c, &apps, &hung, at(5)).unwrap();
    assert_eq!(missing(&c).len(), 2, "captain is not missing, shop is not back");

    let mut quiet = report(at(6)); // no errors, but no claim of a complete listing either
    quiet.workloads.retain(|w| w.key.project != "captain");
    send_with(&mut c, &apps, &quiet, at(6)).unwrap();
    assert_eq!(missing(&c).len(), 2, "an older agent's report neither opens nor clears");

    let mut back = listed(report(at(7)));
    let mut shop = back.workloads[0].clone();
    shop.key.project = "shop".into();
    back.workloads.push(shop);
    send_with(&mut c, &apps, &back, at(7)).unwrap();
    assert_eq!(
        missing(&c),
        [("app:x/old".into(), State::Open, Warn)],
        "one listing brings it back"
    );

    let later = Report { ts: at(8), ..hung };
    send_with(&mut c, &apps[..1], &later, at(8)).unwrap();
    assert!(
        missing(&c).is_empty(),
        "an app taken out of the configuration is retired, seen or not"
    );
}

#[test]
fn an_external_app_is_never_missing() {
    let mut c = db::open_in_memory().unwrap();
    let apps = [app("external/partner", Some("prod"))];
    let at = |m| t0() + mins(m);
    for m in [0, 1, 2] {
        send_with(&mut c, &apps, &listed(report(at(m))), at(m)).unwrap();
    }
    assert!(missing(&c).is_empty(), "it runs on no host skym watches");
}

#[test]
fn a_host_keeps_its_last_known_address() {
    let mut c = db::open_in_memory().unwrap();
    let body = |m| serde_json::to_vec(&report(t0() + mins(m))).unwrap();
    ingest(&mut c, "x", Some("203.0.113.7"), &[], &body(0), t0()).unwrap();
    ingest(&mut c, "x", None, &[], &body(1), t0() + mins(1)).unwrap();
    assert_eq!(hosts::get(&c, "x").unwrap().unwrap().remote_addr.as_deref(), Some("203.0.113.7"));
    ingest(&mut c, "x", Some("203.0.113.8"), &[], &body(2), t0() + mins(2)).unwrap();
    assert_eq!(hosts::get(&c, "x").unwrap().unwrap().remote_addr.as_deref(), Some("203.0.113.8"));
}

#[test]
fn recent_deployments_and_application_exceptions_are_read_by_time() {
    let mut c = db::open_in_memory().unwrap();
    let mut first = report(t0());
    first.exceptions = skym_core::fixtures::full_report().exceptions; // business ones
    first.exceptions.push(failures(&first, 7));
    send(&mut c, &first, t0()).unwrap();
    let mut second = report(t0() + mins(60));
    second.workloads[0].facts.as_mut().unwrap().image = "registry.example.com/captain:9".into();
    send(&mut c, &second, t0() + mins(60)).unwrap();
    let deploys = history::deploys(&c, t0() + mins(30)).unwrap();
    assert_eq!(deploys.len(), 1);
    assert!(history::deploys(&c, t0() + mins(61)).unwrap().is_empty(), "older ones are left out");
    let counted = history::application_exceptions(&c, t0()).unwrap();
    let expected: u32 = first
        .exceptions
        .iter()
        .filter(|g| g.class == ExceptionClass::Application)
        .map(|g| g.count)
        .sum();
    assert!(expected > 0, "the fixture has application exceptions");
    assert_eq!(counted.values().sum::<u32>(), expected, "business ones are not counted");
    assert!(
        history::application_exceptions(&c, t0() + mins(1)).unwrap().is_empty(),
        "by report time"
    );
    let mut proto = report(t0() + mins(61));
    proto.exceptions = vec![ExceptionGroup {
        workload: proto.workloads[0].key.clone(),
        class: ExceptionClass::Application,
        component: "_skym".into(),
        code: "_PROTOCOL_ERROR".into(),
        count: 9,
        final_count: 9,
        first_seen: proto.ts,
        last_seen: proto.ts,
        biz_keys: vec![],
        sample: None,
    }];
    send(&mut c, &proto, proto.ts).unwrap();
    assert!(
        history::application_exceptions(&c, t0() + mins(61)).unwrap().is_empty(),
        "protocol errors are not counted as application failures"
    );
}

#[test]
fn a_complete_listing_archives_deleted_containers_but_keeps_systemd_units() {
    let mut c = db::open_in_memory().unwrap();
    let at = |m| t0() + mins(m);
    for m in [0, 1] {
        send(&mut c, &listed(down(report(at(m)), 0)), at(m)).unwrap();
    }
    assert_eq!(
        open_codes(&c),
        [("workload:x/captain/api".to_string(), IncidentCode::WorkloadDown)]
    );
    assert_eq!(hosts::workloads(&c, "x").unwrap().len(), 3);

    // Container captain/api removed, and systemd unit temporarily omitted (e.g. systemctl error).
    let mut gone = listed(report(at(2)));
    gone.workloads.retain(|w| w.key.project == "pg");
    send(&mut c, &gone, at(2)).unwrap();
    let remaining: Vec<String> = hosts::workloads(&c, "x")
        .unwrap()
        .into_iter()
        .map(|w| format!("{}/{}", w.key.project, w.key.service))
        .collect();
    assert_eq!(
        remaining,
        ["_systemd/xray", "pg/main"],
        "removed container archived at once; systemd unit untouched"
    );
    assert!(open_codes(&c).is_empty(), "removed container's incident is retired");

    // Recreated later: unarchived cleanly.
    send(&mut c, &listed(report(at(3))), at(3)).unwrap();
    assert_eq!(hosts::workloads(&c, "x").unwrap().len(), 3);
}

#[test]
fn a_failed_log_read_does_not_clear_app_exceptions() {
    let mut c = db::open_in_memory().unwrap();
    let at = |m| t0() + mins(m);
    let mut burst = report(at(0));
    burst.exceptions = vec![failures(&burst, 5)];
    send(&mut c, &burst, at(0)).unwrap();
    assert_eq!(
        open_codes(&c),
        [("workload:x/captain/api".to_string(), IncidentCode::AppExceptions)]
    );
    // 35 consecutive passes where log reading failed: never clears.
    for m in 1..=35 {
        let mut r = report(at(m));
        r.workloads[0].state.logs_failed = true;
        r.errors = vec!["logs captain/api: Docker did not answer within 3s".into()];
        send(&mut c, &r, at(m)).unwrap();
    }
    assert_eq!(
        open_codes(&c),
        [("workload:x/captain/api".to_string(), IncidentCode::AppExceptions)],
        "unobserved logs must not advance clear_streak"
    );
    // 30 clean passes after logs work again: resolves.
    for m in 36..=65 {
        send(&mut c, &report(at(m)), at(m)).unwrap();
    }
    assert!(open_codes(&c).is_empty());
}
