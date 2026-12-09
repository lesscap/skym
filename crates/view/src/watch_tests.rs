use super::*;

fn at(min: i64) -> Timestamp {
    Timestamp::from_second(1_790_000_000 + min * 60).unwrap()
}

fn alert(id: &str, severity: Severity) -> Alert {
    Alert {
        id: id.into(),
        severity,
        code: "CERT_EXPIRING".into(),
        subject: "endpoint:https://shop.example.com".into(),
        app: Some("x/shop".into()),
        detail: "certificate expires 2026-10-20 (in 29d)".into(),
        opened_at: at(1),
        resolved_at: None,
        link: "/api/apps/x/shop".into(),
    }
}

fn list(ts: i64, alerts: Vec<Alert>) -> AlertList {
    AlertList { ts: at(ts), alerts }
}

/// The changes alone, as `(key, change, severity)`.
fn changes(events: &[WatchEvent]) -> Vec<(&str, Change, Severity)> {
    events.iter().map(|e| (e.key.as_str(), e.change, e.severity)).collect()
}

/// The state after one good check of `alerts`, from nothing.
fn after(alerts: Vec<Alert>) -> State {
    diff(&State::default(), Ok(&list(10, alerts)), at(10)).1
}

#[test]
fn the_first_check_tells_every_open_alert_and_remembers_it() {
    let (events, state) =
        diff(&State::default(), Ok(&list(10, vec![alert("7", Severity::Warn)])), at(10));
    assert_eq!(changes(&events), [("skym:7", Change::Opened, Severity::Warn)]);
    let e = &events[0];
    assert_eq!(e.title, "CERT_EXPIRING endpoint:https://shop.example.com (x/shop)");
    assert_eq!((e.at, e.link.as_deref()), (at(1), Some("/api/apps/x/shop")));
    assert_eq!(state.last_check, Some(at(10)), "the server's time, not this side's");
    assert_eq!(state.open["skym:7"].severity, Severity::Warn);
}

#[test]
fn nothing_changed_says_nothing() {
    let prev = after(vec![alert("7", Severity::Warn)]);
    let (events, state) = diff(&prev, Ok(&list(11, vec![alert("7", Severity::Warn)])), at(11));
    assert!(events.is_empty());
    assert_eq!(state.last_check, Some(at(11)));
}

#[test]
fn a_rise_to_critical_is_told_once() {
    let prev = after(vec![alert("7", Severity::Warn)]);
    let critical = list(11, vec![alert("7", Severity::Critical)]);
    let (events, state) = diff(&prev, Ok(&critical), at(11));
    assert_eq!(changes(&events), [("skym:7", Change::Escalated, Severity::Critical)]);
    assert_eq!(events[0].at, at(11));
    let (events, _) = diff(&state, Ok(&list(12, vec![alert("7", Severity::Critical)])), at(12));
    assert!(events.is_empty(), "still critical");
}

#[test]
fn an_alert_gone_is_resolved() {
    let prev = after(vec![alert("7", Severity::Warn), alert("8", Severity::Critical)]);
    let resolved = Alert { resolved_at: Some(at(11)), ..alert("8", Severity::Critical) };
    let (events, state) = diff(&prev, Ok(&list(12, vec![resolved])), at(12));
    assert_eq!(
        changes(&events),
        [
            ("skym:8", Change::Resolved, Severity::Critical),
            ("skym:7", Change::Resolved, Severity::Warn),
        ],
        "one the server says resolved, one it no longer lists (a renewed certificate)"
    );
    assert_eq!((events[0].at, events[1].at), (at(11), at(12)));
    assert_eq!(events[1].title, "CERT_EXPIRING endpoint:https://shop.example.com (x/shop)");
    assert!(state.open.is_empty());
}

#[test]
fn an_alert_opened_and_resolved_between_checks_flapped() {
    let prev = after(vec![]);
    let flapped = Alert { resolved_at: Some(at(11)), ..alert("9", Severity::Critical) };
    let (events, state) = diff(&prev, Ok(&list(12, vec![flapped])), at(12));
    assert_eq!(changes(&events), [("skym:9", Change::Flapped, Severity::Critical)]);
    assert_eq!(events[0].at, at(11), "when it resolved: a reopened one keeps its first opened_at");
    assert!(state.open.is_empty(), "nothing left to resolve");
}

#[test]
fn the_server_is_down_after_three_failed_checks_and_up_once_read_again() {
    let mut state = after(vec![alert("7", Severity::Warn)]);
    let mut told = Vec::new();
    for min in 11..15 {
        let (events, next) = diff(&state, Err("connection refused"), at(min));
        told.extend(events);
        state = next;
    }
    assert_eq!(changes(&told), [(SOURCE, Change::SourceDown, Severity::Warn)], "the third, once");
    assert_eq!((told[0].detail.as_str(), told[0].at), ("connection refused", at(13)));
    assert_eq!(state.last_check, Some(at(10)), "the next good check covers the gap");
    assert!(state.open.contains_key("skym:7"), "what was open stays told");
    let (events, state) = diff(&state, Ok(&list(15, vec![alert("7", Severity::Warn)])), at(15));
    assert_eq!(changes(&events), [(SOURCE, Change::SourceUp, Severity::Warn)]);
    assert_eq!(state.failures, 0);
    let mut short = after(vec![]);
    for min in 11..13 {
        short = diff(&short, Err("timeout"), at(min)).1;
    }
    assert!(diff(&short, Ok(&list(13, vec![])), at(13)).0.is_empty(), "two failures are not down");
}
