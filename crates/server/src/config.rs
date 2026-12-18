//! The server configuration (TOML). Tokens are stored only as SHA-256 hashes.

use anyhow::{Context, bail};
use jiff::{SignedDuration, Timestamp};
use reqwest::header::{HeaderName, HeaderValue};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use skym_core::rules::{IncidentCode, Severity};
use skym_core::subject::{AppKey, EXTERNAL, HostId, Subject, valid_job_id};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub database: PathBuf,
    /// Must match the agents' interval: heartbeat timeout is three of them.
    pub report_interval: SignedDuration,
    pub hosts: Vec<HostEntry>,
    pub readers: Vec<Reader>,
    pub pingers: Vec<Pinger>,
    pub mute: Vec<Mute>,
    /// No longer accepted (URLs belong to applications); read only to say so.
    pub endpoints: Vec<toml::Table>,
    pub apps: Vec<AppConfig>,
    pub jobs: Vec<JobConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: ([127, 0, 0, 1], 7280).into(),
            database: "/var/lib/skym-server/skym.db".into(),
            report_interval: SignedDuration::from_secs(60),
            hosts: Vec::new(),
            readers: Vec::new(),
            pingers: Vec::new(),
            mute: Vec::new(),
            endpoints: Vec::new(),
            apps: Vec::new(),
            jobs: Vec::new(),
        }
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct HostEntry {
    pub id: HostId,
    pub token_sha256: String,
    /// Tags for filtering and grouping; its applications inherit them.
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Reader {
    pub name: String,
    pub token_sha256: String,
}

/// A token allowed to call `POST /api/ping/{job}` (and nothing else).
#[derive(Deserialize, Debug, Clone)]
pub struct Pinger {
    pub name: String,
    pub token_sha256: String,
    /// Job ids this pinger may report to; `["*"]` (the default) allows every configured job.
    #[serde(default = "all_jobs")]
    pub jobs: Vec<String>,
}

impl Pinger {
    pub fn allows(&self, job: &str) -> bool {
        self.jobs.iter().any(|j| j == "*" || j == job)
    }
}

fn all_jobs() -> Vec<String> {
    vec!["*".into()]
}

/// A periodic job watched by push heartbeats (`POST /api/ping/{id}`).
#[derive(Deserialize, Debug, Clone)]
pub struct JobConfig {
    pub id: String,
    pub name: Option<String>,
    pub note: Option<String>,
    pub app: Option<AppKey>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub every: SignedDuration,
    #[serde(default = "default_job_grace")]
    pub grace: SignedDuration,
    #[serde(default = "default_job_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub json_equals: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub json_min: BTreeMap<String, f64>,
    #[serde(default)]
    pub json_max: BTreeMap<String, f64>,
}

impl JobConfig {
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }

    pub fn has_assertions(&self) -> bool {
        !self.json_equals.is_empty() || !self.json_min.is_empty() || !self.json_max.is_empty()
    }
}

fn default_job_grace() -> SignedDuration {
    SignedDuration::from_mins(15)
}

fn default_job_severity() -> Severity {
    Severity::Critical
}

#[derive(Deserialize, Debug, Clone)]
pub struct Mute {
    pub subject: Subject,
    pub code: IncidentCode,
    pub reason: Option<String>,
    pub until: Option<Timestamp>,
}

/// A URL the server probes, one of an application's. `expect` replaces the default "below
/// 400" when set; `headers` may hold a token, so their values never leave the configuration.
/// `json_equals` checks the body of an expected answer: JSON Pointer → scalar.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub url: String,
    pub expect: Vec<u16>,
    pub headers: Headers,
    pub json_equals: BTreeMap<String, serde_json::Value>,
    pub app: AppKey,
}

/// Request headers of a probe. They may hold a token, so `Debug` shows only their names.
#[derive(Deserialize, Clone, Default)]
#[serde(transparent)]
pub struct Headers(pub BTreeMap<String, String>);

impl std::ops::Deref for Headers {
    type Target = BTreeMap<String, String>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

/// An application the operator cares about: described, probed, and missed when it is gone.
#[derive(Deserialize, Debug, Clone)]
pub struct AppConfig {
    pub id: AppKey,
    pub name: Option<String>,
    pub env: Option<String>,
    pub note: Option<String>,
    /// Its own tags, besides its host's.
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub probes: Vec<AppProbe>,
}

/// One of an application's URLs.
#[derive(Deserialize, Debug, Clone)]
pub struct AppProbe {
    pub url: String,
    #[serde(default)]
    pub expect: Vec<u16>,
    #[serde(default)]
    pub headers: Headers,
    #[serde(default)]
    pub json_equals: BTreeMap<String, serde_json::Value>,
}

/// A listed application with nothing but its id and environment, for tests.
#[cfg(test)]
pub(crate) fn app_config(id: &str, env: Option<&str>) -> AppConfig {
    AppConfig {
        id: id.parse().unwrap(),
        name: None,
        env: env.map(String::from),
        note: None,
        tags: vec![],
        probes: vec![],
    }
}

impl ServerConfig {
    /// Every URL to probe: the applications' probes.
    pub fn probed(&self) -> Vec<Endpoint> {
        self.apps
            .iter()
            .flat_map(|a| {
                a.probes.iter().map(|p| Endpoint {
                    url: p.url.clone(),
                    expect: p.expect.clone(),
                    headers: p.headers.clone(),
                    json_equals: p.json_equals.clone(),
                    app: a.id.clone(),
                })
            })
            .collect()
    }
}

pub fn load(path: &Path) -> anyhow::Result<ServerConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    parse(&text).with_context(|| format!("invalid {}", path.display()))
}

pub fn parse(text: &str) -> anyhow::Result<ServerConfig> {
    // The parser's own message quotes the offending line, which may hold a probe token.
    let cfg: ServerConfig = toml::from_str(text).map_err(|e| {
        let line = e.span().map(|s| text[..s.start].lines().count().max(1));
        anyhow::anyhow!("{} (line {})", e.message(), line.map_or("?".into(), |l| l.to_string()))
    })?;
    reject_customers(text)?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Customers gave way to tags: a configuration that still has them says so, instead of
/// silently losing its grouping.
fn reject_customers(text: &str) -> anyhow::Result<()> {
    let Ok(table) = text.parse::<toml::Table>() else { return Ok(()) };
    let hosts = table.get("hosts").and_then(|h| h.as_array()).into_iter().flatten();
    let in_a_host = hosts.filter_map(|h| h.get("customer")).next().is_some();
    if table.contains_key("customers") || in_a_host {
        bail!(
            "[[customers]] and a host's customer are no longer read: tag the hosts instead \
             (tags = [\"<customer>\"])"
        );
    }
    Ok(())
}

fn validate(cfg: &ServerConfig) -> anyhow::Result<()> {
    if !cfg.report_interval.is_positive() {
        bail!("report_interval must be positive");
    }
    if !cfg.endpoints.is_empty() {
        bail!(
            "[[endpoints]] is no longer read: move each URL under the [[apps.probes]] of its \
             application (an external application, id = \"external/<name>\", for third-party URLs)"
        );
    }
    let mut ids = BTreeSet::new();
    for h in &cfg.hosts {
        if h.id.is_empty() || h.id.contains(['/', ':']) || h.id == EXTERNAL || !ids.insert(&h.id) {
            bail!("host id {:?} is empty, contains / or :, is \"external\" or is repeated", h.id);
        }
    }
    let hashes = cfg
        .hosts
        .iter()
        .map(|h| &h.token_sha256)
        .chain(cfg.readers.iter().map(|r| &r.token_sha256))
        .chain(cfg.pingers.iter().map(|p| &p.token_sha256));
    let mut seen = BTreeSet::new();
    for hash in hashes {
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            bail!("token_sha256 must be 64 lowercase hex characters");
        }
        if !seen.insert(hash) {
            bail!("a token hash is used twice; every host, reader and pinger needs its own token");
        }
    }
    if let Some(m) = cfg.mute.iter().find(|m| m.code == IncidentCode::Unknown) {
        bail!("mute for {} names an unknown incident code", m.subject);
    }
    let mut apps = BTreeSet::new();
    for a in &cfg.apps {
        let known = a.id.is_external() || cfg.hosts.iter().any(|h| h.id == a.id.host);
        if !known || !apps.insert(&a.id) {
            bail!("app {} is on an unknown host or listed twice", a.id);
        }
        if a.id.is_external() && a.probes.is_empty() {
            bail!("external app {} has no probes: there is nothing to watch", a.id);
        }
    }
    let tagged = cfg.hosts.iter().map(|h| (format!("host {}", h.id), &h.tags));
    let tagged = tagged.chain(cfg.apps.iter().map(|a| (format!("app {}", a.id), &a.tags)));
    let tagged = tagged.chain(cfg.jobs.iter().map(|j| (format!("job {}", j.id), &j.tags)));
    for (owner, tags) in tagged {
        let bad = |t: &&String| {
            t.is_empty()
                || !t.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        };
        if let Some(t) = tags.iter().find(bad) {
            bail!("{owner}: tag {t:?} must be lowercase letters, digits, '.', '_' or '-'");
        }
    }
    let mut job_ids = BTreeSet::new();
    for j in &cfg.jobs {
        validate_job(j, cfg)?;
        if !job_ids.insert(j.id.as_str()) {
            bail!("job {:?} is listed twice", j.id);
        }
    }
    for p in &cfg.pingers {
        if p.name.is_empty() {
            bail!("pinger name must not be empty");
        }
        if p.jobs.is_empty() {
            bail!("pinger {:?} must allow at least one job (or \"*\")", p.name);
        }
        for target in &p.jobs {
            if target != "*" && !job_ids.contains(target.as_str()) {
                bail!("pinger {:?} names unknown job {:?}", p.name, target);
            }
        }
    }
    if let Some(m) = cfg.mute.iter().find(|m| matches!(m.subject, Subject::Unknown(_))) {
        bail!("mute names an unknown kind of subject: {}", m.subject);
    }
    let mut urls = BTreeSet::new();
    for e in &cfg.probed() {
        let url = validate_endpoint(e)?;
        if !urls.insert(url) {
            bail!("endpoint {} is listed twice", e.url);
        }
    }
    Ok(())
}

/// The URL as parsed: `https://a.example` and `https://a.example/` are one endpoint.
fn validate_endpoint(e: &Endpoint) -> anyhow::Result<reqwest::Url> {
    let url = reqwest::Url::parse(&e.url).with_context(|| format!("endpoint {}", e.url))?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        bail!("endpoint {} is not an http(s) URL with a host", e.url);
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("endpoint {} has credentials in the URL; use headers", e.url);
    }
    if let Some(s) = e.expect.iter().find(|s| !(100..=599).contains(*s)) {
        bail!("endpoint {} expects {s}, which is not an HTTP status", e.url);
    }
    for (pointer, value) in &e.json_equals {
        if !pointer.starts_with('/') {
            bail!("endpoint {}: json_equals key {pointer:?} is not a JSON Pointer", e.url);
        }
        if value.is_array() || value.is_object() {
            bail!("endpoint {}: json_equals {pointer} must be a string, number or boolean", e.url);
        }
    }
    for (name, value) in e.headers.iter() {
        HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("endpoint {}: header name {name:?}", e.url))?;
        // The value is a secret: never in an error message.
        HeaderValue::from_str(value).map_err(|_| {
            anyhow::anyhow!("endpoint {}: header {name} has an invalid value", e.url)
        })?;
    }
    Ok(url)
}

fn validate_job(j: &JobConfig, cfg: &ServerConfig) -> anyhow::Result<()> {
    if !valid_job_id(&j.id) {
        bail!("job id {:?} must be lowercase letters, digits, '.', '_' or '-'", j.id);
    }
    if !j.every.is_positive() {
        bail!("job {}: every must be positive", j.id);
    }
    if j.grace.is_negative() {
        bail!("job {}: grace must not be negative", j.id);
    }
    if !matches!(j.severity, Severity::Warn | Severity::Critical) {
        bail!("job {}: severity must be warn or critical", j.id);
    }
    if let Some(app) = &j.app {
        let known = if app.is_external() {
            cfg.apps.iter().any(|a| a.id == *app)
        } else {
            cfg.hosts.iter().any(|h| h.id == app.host)
        };
        if !known {
            bail!("job {}: app {} is on an unknown host or unconfigured external app", j.id, app);
        }
    }
    for (pointer, value) in &j.json_equals {
        if !pointer.starts_with('/') {
            bail!("job {}: json_equals key {pointer:?} is not a JSON Pointer", j.id);
        }
        if value.is_array() || value.is_object() {
            bail!("job {}: json_equals {pointer} must be a string, number or boolean", j.id);
        }
    }
    for (kind, map) in [("json_min", &j.json_min), ("json_max", &j.json_max)] {
        for (pointer, value) in map {
            if !pointer.starts_with('/') {
                bail!("job {}: {kind} key {pointer:?} is not a JSON Pointer", j.id);
            }
            if !value.is_finite() {
                bail!("job {}: {kind} {pointer} must be a finite number", j.id);
            }
        }
    }
    for (pointer, min) in &j.json_min {
        if let Some(max) = j.json_max.get(pointer)
            && min > max
        {
            bail!("job {}: json_min {pointer} ({min}) exceeds json_max ({max})", j.id);
        }
    }
    Ok(())
}

pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A new random token (64 hex characters) and the hash to put in the configuration.
pub fn new_token() -> anyhow::Result<(String, String)> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let hash = sha256_hex(&token);
    Ok((token, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn host(id: &str, h: &str) -> String {
        format!("[[hosts]]\nid = \"{id}\"\ntoken_sha256 = \"{h}\"\n")
    }

    #[test]
    fn valid_configuration_parses_with_defaults() {
        let reader = format!("[[readers]]\nname = \"ops\"\ntoken_sha256 = \"{}\"\n", hash('b'));
        let mute =
            "[[mute]]\nsubject = \"workload:x/legacy/worker\"\ncode = \"WORKLOAD_UNHEALTHY\"\n";
        let cfg = parse(&(host("x", &hash('a')) + &reader + mute)).unwrap();
        assert_eq!(cfg.report_interval, SignedDuration::from_secs(60));
        assert_eq!((cfg.hosts.len(), cfg.readers.len(), cfg.mute.len()), (1, 1, 1));
    }

    #[test]
    fn invalid_configurations_are_rejected() {
        let reader_same =
            format!("[[readers]]\nname = \"ops\"\ntoken_sha256 = \"{}\"\n", hash('a'));
        let cases = [
            (host("x", &hash('a')) + &host("x", &hash('b'))),
            host("a/b", &hash('a')),
            host("x", "short"),
            host("x", &hash('A')),
            (host("x", &hash('a')) + &reader_same),
            "[[mute]]\nsubject = \"nonsense\"\ncode = \"WORKLOAD_DOWN\"\n".to_string(),
            "[[mute]]\nsubject = \"host:x\"\ncode = \"NOT_A_CODE\"\n".to_string(),
            "report_interval = \"0s\"\n".to_string(),
        ];
        for (i, text) in cases.iter().enumerate() {
            assert!(parse(text).is_err(), "case {i} should be rejected");
        }
    }

    fn with_app(app: &str) -> String {
        host("x", &hash('a')) + app
    }

    /// One probe of app x/shop with these fields.
    fn probe(fields: &str) -> String {
        with_app(&format!("[[apps]]\nid = \"x/shop\"\n[[apps.probes]]\n{fields}\n"))
    }

    #[test]
    fn apps_and_their_probes_parse_and_keep_headers_out_of_debug() {
        let cfg = parse(&with_app(
            "[[apps]]\nid = \"x/shop\"\nname = \"Shop\"\nenv = \"prod\"\n\
             [[apps.probes]]\nurl = \"https://shop.example.com/healthz\"\nexpect = [401]\n\
             headers = { Authorization = \"Bearer s3cret\" }\n\
             [[apps]]\nid = \"x/-/redis\"\n\
             [[apps]]\nid = \"external/partner\"\n\
             [[apps.probes]]\nurl = \"http://10.0.0.5:8080/\"\n",
        ))
        .unwrap();
        let probed = cfg.probed();
        let summary: Vec<(&str, String)> =
            probed.iter().map(|e| (e.url.as_str(), e.app.to_string())).collect();
        assert_eq!(
            summary,
            [
                ("https://shop.example.com/healthz", "x/shop".into()),
                ("http://10.0.0.5:8080/", "external/partner".into()),
            ]
        );
        assert_eq!(
            (probed[0].expect.as_slice(), probed[0].headers["Authorization"].as_str()),
            ([401].as_slice(), "Bearer s3cret")
        );
        let health = parse(&probe(
            "url = \"https://shop.example.com/api/health\"\n\
             json_equals = { \"/success\" = true, \"/data/database\" = \"connected\" }",
        ))
        .unwrap();
        let checks = &health.probed()[0].json_equals;
        assert_eq!(
            (checks["/success"].as_bool(), checks["/data/database"].as_str()),
            (Some(true), Some("connected"))
        );
        let shown = format!("{cfg:?}");
        assert!(shown.contains("Authorization") && !shown.contains("s3cret"), "{shown}");
    }

    #[test]
    fn customers_and_endpoints_from_older_versions_are_named() {
        for old in [
            (format!("[[customers]]\nid = \"acme\"\nname = \"Acme\"\n{}", host("x", &hash('a')))),
            format!(
                "[[hosts]]\nid = \"x\"\ncustomer = \"acme\"\ntoken_sha256 = \"{}\"\n",
                hash('a')
            ),
        ] {
            let err = format!("{:#}", parse(&old).unwrap_err());
            assert!(err.contains("customers") && err.contains("tags"), "{err}");
        }
        let old = with_app("[[endpoints]]\nurl = \"https://a.example/\"\n");
        let err = format!("{:#}", parse(&old).unwrap_err());
        assert!(err.contains("[[apps.probes]]") && err.contains("external"), "{err}");
    }

    #[test]
    fn tags_parse_and_bad_ones_are_named() {
        let tagged = format!(
            "[[hosts]]\nid = \"x\"\ntags = [\"acme\", \"cn-1.a_b\"]\ntoken_sha256 = \"{}\"\n",
            hash('a')
        );
        let cfg =
            parse(&(tagged.clone() + "[[apps]]\nid = \"x/shop\"\ntags = [\"billing\"]\n")).unwrap();
        assert_eq!(
            (cfg.hosts[0].tags.len(), cfg.apps[0].tags.as_slice()),
            (2, ["billing".to_string()].as_slice())
        );
        for bad in ["a b", "", "x:y", "Acme"] {
            let text = format!("{tagged}[[apps]]\nid = \"x/shop\"\ntags = [{bad:?}]\n");
            let err = format!("{:#}", parse(&text).unwrap_err());
            assert!(err.contains(&format!("app x/shop: tag {bad:?}")), "{err}");
        }
        let host_bad = tagged.replace("acme", "ac me");
        assert!(parse(&host_bad).is_err(), "a host's tags are checked too");
    }

    #[test]
    fn invalid_apps_and_probes_are_rejected() {
        let cases = [
            with_app("[[apps]]\nid = \"x\"\n"),
            with_app("[[apps]]\nid = \"x/-\"\n"),
            with_app("[[apps]]\nid = \"y/shop\"\n"),
            with_app("[[apps]]\nid = \"x/shop\"\n[[apps]]\nid = \"x/shop\"\n"),
            with_app("[[apps]]\nid = \"external/partner\"\n"),
            host("external", &hash('a')),
            with_app("[[mute]]\nsubject = \"queue:mail\"\ncode = \"WORKLOAD_DOWN\"\n"),
            probe("url = \"not a url\""),
            probe("url = \"ftp://shop.example.com/\""),
            probe("url = \"https://user:pw@shop.example.com/\""),
            probe("url = \"https://user@shop.example.com/\""),
            probe("url = \"https://shop.example.com/\"\nexpect = [99]"),
            probe("url = \"https://shop.example.com/\"\nexpect = [600]"),
            probe("url = \"https://shop.example.com/\"\nheaders = { \"Bad Name\" = \"x\" }"),
            probe("url = \"https://shop.example.com/\"\njson_equals = { success = true }"),
            probe("url = \"https://shop.example.com/\"\njson_equals = { \"/a\" = [1] }"),
            probe("url = \"https://shop.example.com/\"\nheaders = { X-Token = \"a\\nb\" }"),
            probe(
                "url = \"https://a.example\"\n[[apps]]\nid = \"x/blog\"\n[[apps.probes]]\nurl = \"https://a.example/\"",
            ),
        ];
        for text in &cases {
            assert!(parse(text).is_err(), "should be rejected:\n{text}");
        }
        assert!(
            parse(&with_app("[[mute]]\nsubject = \"app:x/shop\"\ncode = \"APP_MISSING\"\n"))
                .is_ok()
        );
        let broken = probe("url = \"https://a.example/\"\nheaders = { X-Token = \"s3cret\" ");
        let err = parse(&broken).unwrap_err();
        assert!(!format!("{err:#}").contains("s3cret"), "a syntax error does not quote the line");
        assert!(format!("{err:#}").contains("(line "), "{err:#}");
        let err =
            parse(&probe("url = \"https://a.example/\"\nheaders = { X-Token = \"s3cret\\n\" }"))
                .unwrap_err();
        assert!(!format!("{err:#}").contains("s3cret"), "a bad value is never echoed");
    }

    #[test]
    fn load_reads_and_validates_a_file() {
        let path =
            std::env::temp_dir().join(format!("skym-server-test-{}.toml", std::process::id()));
        std::fs::write(&path, host("x", &hash('a'))).unwrap();
        assert_eq!(load(&path).unwrap().hosts[0].id, "x");
        std::fs::write(&path, host("a/b", &hash('a'))).unwrap();
        assert!(load(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(load(&path).is_err(), "a missing file is an error");
    }

    #[test]
    fn tokens_are_random_and_hash_to_their_entry() {
        let (a, ha) = new_token().unwrap();
        let (b, _) = new_token().unwrap();
        assert_ne!(a, b);
        assert_eq!((a.len(), sha256_hex(&a)), (64, ha));
    }
}
