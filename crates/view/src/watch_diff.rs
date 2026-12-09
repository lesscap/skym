//! What changed since the last check: the events `skym-view watch` prints. Pure.

use crate::api::{Alert, AlertList};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use skym_core::rules::Severity;
use std::collections::BTreeMap;

/// The key of the server's own reachability.
pub const SOURCE: &str = "skym:source";

/// Failed checks in a row before the server is said to be unreachable.
pub const DOWN_AFTER: u32 = 3;

/// What the last check left: kept between runs, for `skym-view watch` alone.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct State {
    /// The server's time of the last good check: the next asks what resolved since.
    pub last_check: Option<Timestamp>,
    /// Every open alert told, by key.
    pub open: BTreeMap<String, Told>,
    /// Checks failed in a row.
    pub failures: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Told {
    pub severity: Severity,
    pub title: String,
}

/// One change, a JSON line: the whole interface between `skym-view watch` and whatever
/// delivers it.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct WatchEvent {
    /// `skym:<incident id>`: the same for one problem from its start to its end.
    pub key: String,
    pub change: Change,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// When it happened (UTC).
    pub at: Timestamp,
    /// Where to read more in skym's API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Opened,
    Escalated,
    Resolved,
    /// Opened and resolved between two checks.
    Flapped,
    /// The server could not be read `DOWN_AFTER` times in a row.
    SourceDown,
    SourceUp,
}

/// The events since `prev`, and the state to keep. `fetched` is the server's answer, or why
/// there is none; `now` dates what only this side sees (the server being unreachable).
pub fn diff(
    prev: &State,
    fetched: Result<&AlertList, &str>,
    now: Timestamp,
) -> (Vec<WatchEvent>, State) {
    let list = match fetched {
        Ok(list) => list,
        Err(why) => {
            let failures = prev.failures + 1;
            let down = (failures == DOWN_AFTER).then(|| source(Change::SourceDown, why, now));
            return (down.into_iter().collect(), State { failures, ..prev.clone() });
        }
    };
    let up = (prev.failures >= DOWN_AFTER).then(|| {
        let detail = format!("after {} failed checks", prev.failures);
        source(Change::SourceUp, &detail, now)
    });
    let (open, gone): (Vec<&Alert>, Vec<&Alert>) =
        list.alerts.iter().partition(|a| a.resolved_at.is_none());
    let told = |a: &Alert| prev.open.get(&key(a));
    let changed = open.iter().filter_map(|a| match told(a) {
        None => Some(event(a, Change::Opened, a.opened_at)),
        Some(t) if a.severity > t.severity => Some(event(a, Change::Escalated, list.ts)),
        Some(_) => None,
    });
    // A problem that reopened keeps its first `opened_at`: when it ended dates it better.
    let ended = gone.iter().map(|a| {
        let change = if told(a).is_some() { Change::Resolved } else { Change::Flapped };
        event(a, change, a.resolved_at.unwrap_or(list.ts))
    });
    let open_now: BTreeMap<String, Told> =
        open.iter().map(|a| (key(a), Told { severity: a.severity, title: title(a) })).collect();
    let vanished = prev
        .open
        .iter()
        .filter(|(k, _)| !open_now.contains_key(*k) && !gone.iter().any(|a| key(a) == **k))
        .map(|(k, t)| WatchEvent {
            key: k.clone(),
            change: Change::Resolved,
            severity: t.severity,
            title: t.title.clone(),
            detail: "no longer alerting".into(),
            at: list.ts,
            link: None,
        });
    let events = up.into_iter().chain(changed).chain(ended).chain(vanished).collect();
    (events, State { last_check: Some(list.ts), open: open_now, failures: 0 })
}

fn key(a: &Alert) -> String {
    format!("skym:{}", a.id)
}

fn title(a: &Alert) -> String {
    match &a.app {
        Some(app) => format!("{} {} ({app})", a.code, a.subject),
        None => format!("{} {}", a.code, a.subject),
    }
}

fn event(a: &Alert, change: Change, at: Timestamp) -> WatchEvent {
    WatchEvent {
        key: key(a),
        change,
        severity: a.severity,
        title: title(a),
        detail: a.detail.clone(),
        at,
        link: Some(a.link.clone()),
    }
}

fn source(change: Change, detail: &str, now: Timestamp) -> WatchEvent {
    let title = match change {
        Change::SourceDown => "skym-server unreachable",
        _ => "skym-server reachable again",
    };
    WatchEvent {
        key: SOURCE.into(),
        change,
        severity: Severity::Warn,
        title: title.into(),
        detail: detail.into(),
        at: now,
        link: None,
    }
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;
