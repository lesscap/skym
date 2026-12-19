//! What is worth alerting someone about now: `GET /api/alerts`. Pure and stateless: the
//! same incidents always give the same alerts; a watcher keeps its own memory.

use crate::lifecycle::{Incident, State};
use jiff::Timestamp;
use serde::Serialize;
use skym_core::rules::{IncidentCode, Severity};
use skym_core::view::IncidentView;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct AlertList {
    /// The server's time of the answer: the `since` of the next call, whatever the caller's clock.
    pub ts: Timestamp,
    pub alerts: Vec<Alert>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Alert {
    /// The incident's id: the same while it lasts, and when it reopens.
    pub id: String,
    pub severity: Severity,
    pub code: IncidentCode,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub detail: String,
    pub opened_at: Timestamp,
    /// Only on an incident that resolved since `since`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<Timestamp>,
    /// Where to read more in the API.
    pub link: String,
}

/// The alerts among these incidents, each with its view, worst and oldest first:
/// - an open `CERT_EXPIRING`, warn or critical;
/// - any other open critical incident (it opened after its confirming matches already);
/// - an incident that reached critical and resolved since `since`, which a watcher checking
///   now and then would otherwise miss.
///
/// Pending and muted incidents never alert, nor do other warnings (a filling disk) or `info`.
pub fn select(incidents: &[(Incident, IncidentView)], since: Option<Timestamp>) -> Vec<Alert> {
    let mut alerts: Vec<Alert> = incidents
        .iter()
        .filter(|(i, v)| alerts_now(i, v, since))
        .map(|(i, v)| alert(i, v))
        .collect();
    alerts.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.opened_at.cmp(&b.opened_at)));
    alerts
}

fn alerts_now(i: &Incident, v: &IncidentView, since: Option<Timestamp>) -> bool {
    if v.muted {
        return false;
    }
    match i.state {
        State::Pending => false,
        State::Open => {
            i.severity >= Severity::Critical
                || (i.code == IncidentCode::CertExpiring && i.severity >= Severity::Warn)
        }
        State::Resolved => {
            let recent = since.zip(i.resolved_at).is_some_and(|(since, at)| at >= since);
            recent && i.peak_severity >= Severity::Critical
        }
    }
}

fn alert(i: &Incident, v: &IncidentView) -> Alert {
    let link = ["job", "workload", "app", "host"].iter().find_map(|k| v.links.get(*k));
    Alert {
        id: i.id.map_or_else(String::new, |id| id.to_string()),
        severity: if i.state == State::Resolved { i.peak_severity } else { i.severity },
        code: i.code,
        subject: i.subject.to_string(),
        app: v.app.as_ref().map(ToString::to_string),
        detail: i.detail.clone(),
        opened_at: i.opened_at.unwrap_or(i.first_match_at),
        resolved_at: i.resolved_at.filter(|_| i.state == State::Resolved),
        link: link.cloned().unwrap_or_else(|| "/api/overview".to_string()),
    }
}

#[cfg(test)]
#[path = "alerts_tests.rs"]
mod tests;
