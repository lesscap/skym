//! The query API of `skym-server`, read into the core view types.

use jiff::Timestamp;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use skym_core::rules::Severity;
use skym_core::subject::{AppKey, HostId, WorkloadKey, encode};
use skym_core::view::{
    AppList, AppView, ExceptionList, HostView, IncidentList, Overview, Timeline, WorkloadView,
};
use std::time::Duration;

/// What to read; also what an answer belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Overview,
    /// Open incidents, muted ones included (the overview leaves those out).
    Muted,
    Host(HostId),
    Workload(WorkloadKey),
    Exceptions(HostId),
    Timeline {
        host: HostId,
        workload: Option<WorkloadKey>,
        since: &'static str,
    },
    Apps,
    App(AppKey),
}

#[derive(Debug)]
pub enum Payload {
    Overview(Overview),
    Muted(IncidentList),
    Host(HostView),
    Workload(WorkloadView),
    Exceptions(ExceptionList),
    Timeline(Timeline),
    Apps(AppList),
    App(AppView),
}

/// `GET /api/alerts`: what is worth alerting someone about, as the server judges it.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct AlertList {
    /// The server's time of the answer.
    pub ts: Timestamp,
    pub alerts: Vec<Alert>,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct Alert {
    pub id: String,
    pub severity: Severity,
    pub code: String,
    pub subject: String,
    #[serde(default)]
    pub app: Option<String>,
    pub detail: String,
    pub opened_at: Timestamp,
    /// Set on a critical incident that resolved since the `since` asked for.
    #[serde(default)]
    pub resolved_at: Option<Timestamp>,
    pub link: String,
}

/// The path of `alerts`: the open alerts, and with `since` those resolved since then too.
pub fn alerts_path(since: Option<Timestamp>) -> String {
    since.map_or_else(
        || "/api/alerts".into(),
        |t| format!("/api/alerts?since={}", encode(&t.to_string())),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The token is wrong: nothing will work until it is fixed.
    Unauthorized,
    /// No answer (network, TLS, timeout); the reason as text.
    Unreachable(String),
    /// An answer that is not the expected view.
    Bad(String),
}

impl Request {
    /// The API path, with every segment and value percent-encoded.
    pub fn path(&self) -> String {
        match self {
            Request::Overview => "/api/overview".into(),
            Request::Muted => "/api/incidents?include_muted=true&limit=1000".into(),
            Request::Host(h) => format!("/api/hosts/{}", encode(h)),
            Request::Workload(k) => format!(
                "/api/hosts/{}/workloads/{}/{}",
                encode(&k.host),
                encode(&k.project),
                encode(&k.service)
            ),
            Request::Exceptions(h) => format!("/api/exceptions?host={}&since=1h", encode(h)),
            Request::Timeline { host, workload, since } => {
                let workload = workload.as_ref().map_or(String::new(), |k| {
                    format!("&workload={}/{}", encode(&k.project), encode(&k.service))
                });
                format!("/api/timeline?host={}{workload}&since={since}&limit=500", encode(host))
            }
            Request::Apps => "/api/apps".into(),
            Request::App(a) => a.path(),
        }
    }
}

pub struct Client {
    http: reqwest::Client,
    server: String,
    token: String,
}

impl Client {
    pub fn new(server: &str, token: String) -> anyhow::Result<Self> {
        install_tls();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("skym-view/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Client { http, server: server.to_string(), token })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub async fn fetch(&self, request: &Request) -> Result<Payload, FetchError> {
        Ok(match request {
            Request::Overview => Payload::Overview(self.get(&request.path()).await?),
            Request::Muted => Payload::Muted(self.get(&request.path()).await?),
            Request::Host(_) => Payload::Host(self.get(&request.path()).await?),
            Request::Workload(_) => Payload::Workload(self.get(&request.path()).await?),
            Request::Exceptions(_) => Payload::Exceptions(self.get(&request.path()).await?),
            Request::Timeline { .. } => Payload::Timeline(self.get(&request.path()).await?),
            Request::Apps => Payload::Apps(self.get(&request.path()).await?),
            Request::App(_) => Payload::App(self.get(&request.path()).await?),
        })
    }

    pub async fn alerts(&self, since: Option<Timestamp>) -> Result<AlertList, FetchError> {
        self.get(&alerts_path(since)).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, FetchError> {
        let url = format!("{}{path}", self.server);
        let response = self
            .http
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| FetchError::Unreachable(chain(&e)))?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(|e| FetchError::Unreachable(chain(&e)))?;
        match status {
            401 | 403 => Err(FetchError::Unauthorized),
            200 => serde_json::from_str(&body).map_err(|e| FetchError::Bad(e.to_string())),
            _ => Err(FetchError::Bad(format!("{status}: {body}"))),
        }
    }
}

/// ring is the only TLS provider in the build; installed once, before the first client.
fn install_tls() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if rustls::crypto::ring::default_provider().install_default().is_err() {
            eprintln!("warning: a TLS provider was already installed");
        }
    });
}

/// reqwest keeps the cause (refused, timed out, bad certificate) in the source chain.
fn chain(e: &dyn std::error::Error) -> String {
    std::iter::successors(Some(e), |e| e.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_encode_names_and_carry_the_window() {
        let key = WorkloadKey { host: "x".into(), project: "-".into(), service: "api#2".into() };
        assert_eq!(Request::Workload(key.clone()).path(), "/api/hosts/x/workloads/-/api%232");
        let timeline = Request::Timeline { host: "x".into(), workload: Some(key), since: "7d" };
        assert_eq!(timeline.path(), "/api/timeline?host=x&workload=-/api%232&since=7d&limit=500");
        let host_only = Request::Timeline { host: "x".into(), workload: None, since: "6h" };
        assert_eq!(host_only.path(), "/api/timeline?host=x&since=6h&limit=500");
        assert_eq!(Request::Exceptions("x".into()).path(), "/api/exceptions?host=x&since=1h");
        assert_eq!(Request::App("y/nile".parse().unwrap()).path(), "/api/apps/y/nile");
        assert_eq!(Request::App("i/-/hb bs".parse().unwrap()).path(), "/api/apps/i/-/hb%20bs");
        assert_eq!(alerts_path(None), "/api/alerts");
        let since: Timestamp = "2026-12-09T12:00:00Z".parse().unwrap();
        assert_eq!(alerts_path(Some(since)), "/api/alerts?since=2026-12-09T12%3A00%3A00Z");
    }
}
