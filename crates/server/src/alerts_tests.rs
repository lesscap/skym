use super::*;
use crate::api::views::{Context, incident_view};
use crate::config::{Endpoint, Headers, Mute};
use std::collections::BTreeMap;

fn at(min: i64) -> Timestamp {
    Timestamp::from_second(1_790_000_000 + min * 60).unwrap()
}

fn incident(id: i64, subject: &str, code: IncidentCode, severity: Severity) -> Incident {
    let subject: skym_core::subject::Subject = subject.parse().unwrap();
    Incident {
        id: Some(id),
        host: subject.host().cloned(),
        subject,
        code,
        state: State::Open,
        severity,
        peak_severity: severity,
        detail: "d".into(),
        match_streak: 2,
        clear_streak: 0,
        first_match_at: at(0),
        opened_at: Some(at(1)),
        last_seen: at(10),
        resolved_at: None,
    }
}

fn resolved(i: Incident, min: i64) -> Incident {
    Incident { state: State::Resolved, resolved_at: Some(at(min)), ..i }
}

/// `select` over these incidents, `mutes` applied, the shop's URL probed for its application.
fn alerts(incidents: &[Incident], mutes: &[Mute], since: Option<Timestamp>) -> Vec<Alert> {
    let probed = [Endpoint {
        url: "https://shop.example.com".into(),
        expect: vec![],
        headers: Headers::default(),
        json_equals: Default::default(),
        app: "x/shop".parse().unwrap(),
    }];
    let (stopped, hosts_seen, urls_seen, jobs_seen) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let cx = Context {
        mutes,
        stopped: &stopped,
        probed: &probed,
        jobs: &[],
        hosts_seen: &hosts_seen,
        urls_seen: &urls_seen,
        jobs_seen: &jobs_seen,
        now: at(20),
    };
    let pairs: Vec<_> = incidents.iter().map(|i| (i.clone(), incident_view(i, &cx))).collect();
    select(&pairs, since)
}

fn ids(alerts: &[Alert]) -> Vec<&str> {
    alerts.iter().map(|a| a.id.as_str()).collect()
}

const CERT: &str = "endpoint:https://shop.example.com";

#[test]
fn an_expiring_certificate_alerts_as_soon_as_it_is_warned() {
    let warn = incident(1, CERT, IncidentCode::CertExpiring, Severity::Warn);
    let critical = incident(2, CERT, IncidentCode::CertExpiring, Severity::Critical);
    let found = alerts(&[warn, critical], &[], None);
    assert_eq!(ids(&found), ["2", "1"], "worst first");
    let warn = &found[1];
    assert_eq!(warn.severity, Severity::Warn);
    assert_eq!(warn.app.as_deref(), Some("x/shop"));
    assert_eq!(warn.link, "/api/apps/x/shop");
    assert_eq!(warn.opened_at, at(1));
    assert_eq!(warn.resolved_at, None);
}

#[test]
fn other_problems_alert_once_open_and_critical() {
    let down = incident(1, "workload:x/shop/api", IncidentCode::WorkloadDown, Severity::Critical);
    let disk = incident(2, "mount:x:/", IncidentCode::DiskFilling, Severity::Warn);
    let logs = incident(3, "host:x", IncidentCode::LogUnbounded, Severity::Info);
    let found = alerts(&[down, disk, logs], &[], None);
    assert_eq!(ids(&found), ["1"], "a warning other than a certificate's, and info, wait");
    assert_eq!(found[0].link, "/api/hosts/x/workloads/shop/api");
}

#[test]
fn a_pending_incident_has_not_opened_yet() {
    let once = Incident {
        state: State::Pending,
        match_streak: 1,
        opened_at: None,
        ..incident(1, CERT, IncidentCode::EndpointDown, Severity::Critical)
    };
    assert!(alerts(&[once], &[], None).is_empty());
}

#[test]
fn a_muted_incident_never_alerts() {
    let down = incident(1, "host:x", IncidentCode::HeartbeatLost, Severity::Critical);
    let mute =
        Mute { subject: "host:x".parse().unwrap(), code: down.code, reason: None, until: None };
    let over = Mute { until: Some(at(15)), ..mute.clone() };
    assert!(alerts(std::slice::from_ref(&down), &[mute], None).is_empty());
    assert_eq!(ids(&alerts(&[down], &[over], None)), ["1"], "the mute is over");
}

#[test]
fn a_critical_problem_resolved_since_the_last_call_still_alerts() {
    let flapped = Incident {
        severity: Severity::Warn, // decayed before it resolved
        peak_severity: Severity::Critical,
        ..resolved(incident(1, CERT, IncidentCode::EndpointDown, Severity::Critical), 12)
    };
    let found = alerts(std::slice::from_ref(&flapped), &[], Some(at(11)));
    assert_eq!(ids(&found), ["1"]);
    assert_eq!((found[0].severity, found[0].resolved_at), (Severity::Critical, Some(at(12))));
    assert!(alerts(std::slice::from_ref(&flapped), &[], Some(at(13))).is_empty(), "before since");
    assert!(alerts(std::slice::from_ref(&flapped), &[], None).is_empty(), "no since, none");
    let warned = resolved(incident(2, CERT, IncidentCode::CertExpiring, Severity::Warn), 12);
    assert!(alerts(&[warned], &[], Some(at(11))).is_empty(), "never critical");
}
