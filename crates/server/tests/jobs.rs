//! Periodic job push heartbeats: authentication, assertions, overdue detection and alerts.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use skym_core::rules::Severity;
use skym_server::api::{AppState, router};
use skym_server::config::{HostEntry, JobConfig, Pinger, Reader, ServerConfig, parse, sha256_hex};
use skym_server::evaluate::{job_ping, jobs_once};
use skym_server::{db, store::Store};
use std::collections::BTreeMap;
use tower::ServiceExt;

const HOST_TOKEN: &str = "host-x-token";
const READER_TOKEN: &str = "reader-token";
const SHARED_PING_TOKEN: &str = "shared-ping-token";
const SCOPED_PING_TOKEN: &str = "scoped-ping-token";

fn dedao_job() -> JobConfig {
    JobConfig {
        id: "dedao-daily".into(),
        name: Some("得到每日采集".into()),
        note: Some("Mac mini launchd 05:00".into()),
        app: Some("x/brain2".parse().unwrap()),
        tags: vec!["mini".into()],
        every: SignedDuration::from_hours(24),
        grace: SignedDuration::from_mins(30),
        severity: Severity::Critical,
        json_equals: BTreeMap::from([("/ok".into(), Value::Bool(true))]),
        json_min: BTreeMap::from([("/total".into(), 300.0)]),
        json_max: BTreeMap::from([("/errors".into(), 0.0)]),
    }
}

fn backup_job() -> JobConfig {
    JobConfig {
        id: "chat-backup".into(),
        name: None,
        note: None,
        app: None,
        tags: vec![],
        every: SignedDuration::from_hours(24),
        grace: SignedDuration::from_mins(15),
        severity: Severity::Critical,
        json_equals: BTreeMap::new(),
        json_min: BTreeMap::new(),
        json_max: BTreeMap::new(),
    }
}

fn server(jobs: Vec<JobConfig>) -> (Router, AppState) {
    let cfg = ServerConfig {
        hosts: vec![HostEntry {
            id: "x".into(),
            token_sha256: sha256_hex(HOST_TOKEN),
            tags: vec![],
        }],
        readers: vec![Reader { name: "ops".into(), token_sha256: sha256_hex(READER_TOKEN) }],
        pingers: vec![
            Pinger {
                name: "shared".into(),
                token_sha256: sha256_hex(SHARED_PING_TOKEN),
                jobs: vec!["*".into()],
            },
            Pinger {
                name: "backup-only".into(),
                token_sha256: sha256_hex(SCOPED_PING_TOKEN),
                jobs: vec!["chat-backup".into()],
            },
        ],
        jobs,
        ..ServerConfig::default()
    };
    let state = AppState::new(Store::new(db::open_in_memory().unwrap()), cfg, Timestamp::now());
    (router(state.clone()), state)
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Vec<u8>>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(body.map_or_else(Body::empty, Body::from)).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn pinger_auth_and_role_isolation() {
    let (app, _) = server(vec![dedao_job(), backup_job()]);
    assert_eq!(
        call(&app, "POST", "/api/ping/chat-backup", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "POST", "/api/ping/chat-backup", Some(HOST_TOKEN), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "POST", "/api/ping/chat-backup", Some(READER_TOKEN), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/api/jobs", Some(SHARED_PING_TOKEN), None).await.0,
        StatusCode::UNAUTHORIZED,
        "a pinger token cannot read the query API"
    );
    assert_eq!(
        call(&app, "POST", "/api/report", Some(SHARED_PING_TOKEN), Some(b"{}".to_vec())).await.0,
        StatusCode::UNAUTHORIZED,
        "a pinger token cannot spoof a host report"
    );
    assert_eq!(
        call(&app, "POST", "/api/ping/dedao-daily", Some(SCOPED_PING_TOKEN), None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "POST", "/api/ping/no-such-job", Some(SHARED_PING_TOKEN), None).await.0,
        StatusCode::NOT_FOUND
    );
    let oversized = vec![b'x'; 17 * 1024];
    assert_eq!(
        call(&app, "POST", "/api/ping/chat-backup", Some(SHARED_PING_TOKEN), Some(oversized))
            .await
            .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn ping_lifecycle_assertions_and_alerts() {
    let (app, _) = server(vec![dedao_job(), backup_job()]);

    // Before any ping: status is unknown.
    let (code, listed) = call(&app, "GET", "/api/jobs", Some(READER_TOKEN), None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(listed["jobs"].as_array().unwrap().len(), 2);
    assert_eq!(listed["jobs"][0]["status"], "unknown");

    // Passing ping with JSON metrics.
    let ok_body = br#"{"ok": true, "total": 310, "errors": 0}"#.to_vec();
    let (code, res) =
        call(&app, "POST", "/api/ping/dedao-daily", Some(SHARED_PING_TOKEN), Some(ok_body)).await;
    assert_eq!((code, res["status"].as_str()), (StatusCode::OK, Some("ok")));

    let (_, listed) = call(&app, "GET", "/api/jobs", Some(READER_TOKEN), None).await;
    let dedao =
        listed["jobs"].as_array().unwrap().iter().find(|j| j["id"] == "dedao-daily").unwrap();
    assert_eq!(dedao["status"], "ok");
    let first_ok = dedao["last_ok_at"].as_str().unwrap().to_string();

    // Exit code 0, but directory overwritten (total dropped to 50): opens JOB_FAILED immediately.
    let bad_body = br#"{"ok": true, "total": 50, "errors": 0}"#.to_vec();
    let (code, res) =
        call(&app, "POST", "/api/ping/dedao-daily", Some(SHARED_PING_TOKEN), Some(bad_body)).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(res["status"], "failed");
    assert_eq!(res["error"], "/total = 50 < min 300");

    // Failed ping does not overwrite last_ok_at, and alerts with app + /api/jobs link.
    let (_, listed) = call(&app, "GET", "/api/jobs", Some(READER_TOKEN), None).await;
    let dedao =
        listed["jobs"].as_array().unwrap().iter().find(|j| j["id"] == "dedao-daily").unwrap();
    assert_eq!(dedao["status"], "critical");
    assert_eq!(dedao["last_ok_at"].as_str(), Some(first_ok.as_str()));
    assert_eq!(dedao["last_error"], "/total = 50 < min 300");

    let (_, alerts) = call(&app, "GET", "/api/alerts", Some(READER_TOKEN), None).await;
    let list = alerts["alerts"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["code"], "JOB_FAILED");
    assert_eq!(list[0]["subject"], "job:dedao-daily");
    assert_eq!(list[0]["app"], "x/brain2");
    assert_eq!(list[0]["link"], "/api/jobs");

    // Explicit /fail route with plain-text output clipped to <= 2 KiB on UTF-8 boundary.
    let long_utf8 = "备份失败：磁盘空间不足\n".repeat(200);
    let (code, res) = call(
        &app,
        "POST",
        "/api/ping/chat-backup/fail",
        Some(SCOPED_PING_TOKEN),
        Some(long_utf8.into_bytes()),
    )
    .await;
    assert_eq!((code, res["status"].as_str()), (StatusCode::OK, Some("failed")));
    let (_, listed) = call(&app, "GET", "/api/jobs", Some(READER_TOKEN), None).await;
    let backup =
        listed["jobs"].as_array().unwrap().iter().find(|j| j["id"] == "chat-backup").unwrap();
    assert!(backup["last_output"].as_str().unwrap().len() <= 2048);
    assert!(backup["incidents"][0]["detail"].as_str().unwrap().contains("备份失败：磁盘空间不足"));

    // Next good ping resolves JOB_FAILED.
    let ok_body = br#"{"ok": true, "total": 312, "errors": 0}"#.to_vec();
    let (code, res) =
        call(&app, "POST", "/api/ping/dedao-daily", Some(SHARED_PING_TOKEN), Some(ok_body)).await;
    assert_eq!((code, res["status"].as_str()), (StatusCode::OK, Some("ok")));

    let (_, alerts) = call(&app, "GET", "/api/alerts?since=1m", Some(READER_TOKEN), None).await;
    let dedao_alert = alerts["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["subject"] == "job:dedao-daily")
        .unwrap();
    assert!(dedao_alert["resolved_at"].is_string(), "resolved alert reported for the since window");
}

#[test]
fn overdue_cold_start_failure_keeps_timer_and_removed_job_retires() {
    let mut c = db::open_in_memory().unwrap();
    let cfg = vec![backup_job()];
    let t0: Timestamp = "2026-12-18T00:00:00Z".parse().unwrap();
    let hrs = SignedDuration::from_hours;
    let mins = SignedDuration::from_mins;

    // First scan seeds first_seen = t0: within 24h + 15m, no JOB_MISSED (cold-start protection).
    jobs_once(&mut c, &cfg, t0).unwrap();
    jobs_once(&mut c, &cfg, t0 + hrs(24) + mins(15)).unwrap();
    assert!(skym_server::store::incidents::active_jobs(&c).unwrap().is_empty());

    // One minute past deadline: JOB_MISSED opens.
    jobs_once(&mut c, &cfg, t0 + hrs(24) + mins(16)).unwrap();
    let active = skym_server::store::incidents::active_jobs(&c).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].code, skym_core::rules::IncidentCode::JobMissed);

    // A failed ping opens JOB_FAILED and MUST NOT clear JOB_MISSED or reset the overdue timer.
    let out = job_ping(&mut c, &cfg[0], 1, false, b"oss timeout", t0 + hrs(24) + mins(20)).unwrap();
    assert!(!out.ok);
    jobs_once(&mut c, &cfg, t0 + hrs(24) + mins(21)).unwrap();
    let mut codes: Vec<_> = skym_server::store::incidents::active_jobs(&c)
        .unwrap()
        .into_iter()
        .map(|i| i.code)
        .collect();
    codes.sort();
    assert_eq!(
        codes,
        [skym_core::rules::IncidentCode::JobMissed, skym_core::rules::IncidentCode::JobFailed]
    );

    // A succeeding ping clears BOTH JOB_MISSED and JOB_FAILED and resets the deadline.
    let t_ok = t0 + hrs(24) + mins(25);
    let out = job_ping(&mut c, &cfg[0], 0, false, b"done", t_ok).unwrap();
    assert!(out.ok);
    assert!(skym_server::store::incidents::active_jobs(&c).unwrap().is_empty());

    // Overdue again after t_ok + 24h + 15m; removing the job from config retires it and prunes row.
    jobs_once(&mut c, &cfg, t_ok + hrs(24) + mins(16)).unwrap();
    assert_eq!(skym_server::store::incidents::active_jobs(&c).unwrap().len(), 1);
    jobs_once(&mut c, &[], t_ok + hrs(24) + mins(20)).unwrap();
    assert!(skym_server::store::incidents::active_jobs(&c).unwrap().is_empty());
    assert!(skym_server::store::jobs::all(&c).unwrap().is_empty());
}

#[test]
fn config_validates_jobs_and_pingers() {
    let h1 = "a".repeat(64);
    let h2 = "b".repeat(64);
    let good = format!(
        r#"
[[hosts]]
id = "x"
token_sha256 = "{h1}"

[[pingers]]
name = "shared"
token_sha256 = "{h2}"

[[jobs]]
id = "dedao-daily"
app = "x/julia"
every = "24h"
json_equals = {{ "/ok" = true }}
json_min = {{ "/total" = 300 }}
json_max = {{ "/errors" = 0 }}
"#
    );
    let cfg = parse(&good).unwrap();
    assert_eq!(cfg.pingers[0].jobs, ["*"]);
    assert_eq!(cfg.jobs[0].grace, SignedDuration::from_mins(15));
    assert_eq!(cfg.jobs[0].severity, Severity::Critical);

    let bad_cases = [
        // duplicate token hash between host and pinger
        format!(
            "[[hosts]]\nid=\"x\"\ntoken_sha256=\"{h1}\"\n[[pingers]]\nname=\"p\"\ntoken_sha256=\"{h1}\"\n"
        ),
        // invalid job id (uppercase)
        "[[jobs]]\nid=\"Bad\"\nevery=\"1h\"\n".into(),
        // non-positive every
        "[[jobs]]\nid=\"j\"\nevery=\"0s\"\n".into(),
        // negative grace
        "[[jobs]]\nid=\"j\"\nevery=\"1h\"\ngrace=\"-1m\"\n".into(),
        // severity info rejected
        "[[jobs]]\nid=\"j\"\nevery=\"1h\"\nseverity=\"info\"\n".into(),
        // unknown app host
        "[[jobs]]\nid=\"j\"\napp=\"ghost/app\"\nevery=\"1h\"\n".into(),
        // json_min > json_max
        "[[jobs]]\nid=\"j\"\nevery=\"1h\"\njson_min={\"/n\"=10}\njson_max={\"/n\"=5}\n".into(),
        // pinger names unknown job
        format!("[[pingers]]\nname=\"p\"\ntoken_sha256=\"{h2}\"\njobs=[\"missing\"]\n"),
    ];
    for case in bad_cases {
        assert!(parse(&case).is_err(), "expected config error for:\n{case}");
    }
}

#[tokio::test]
async fn ping_output_is_redacted_before_storage() {
    let (app, _) = server(vec![backup_job()]);
    let secret_body = concat!(
        "auth failed: Bearer super-secret-jwt-token\n",
        "dsn=postgres://admin:hunter2@db.internal/app api_key=sk_live_99999\n",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature_part\n",
        "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n",
    );
    let (code, res) = call(
        &app,
        "POST",
        "/api/ping/chat-backup/fail",
        Some(SCOPED_PING_TOKEN),
        Some(secret_body.as_bytes().to_vec()),
    )
    .await;
    assert_eq!((code, res["status"].as_str()), (StatusCode::OK, Some("failed")));

    let (_, listed) = call(&app, "GET", "/api/jobs", Some(READER_TOKEN), None).await;
    let job = &listed["jobs"][0];
    let output = job["last_output"].as_str().unwrap();
    let detail = job["incidents"][0]["detail"].as_str().unwrap();
    let (_, alerts) = call(&app, "GET", "/api/alerts", Some(READER_TOKEN), None).await;
    let alert_detail = alerts["alerts"][0]["detail"].as_str().unwrap();
    for leaked in [
        "super-secret-jwt-token",
        "hunter2",
        "sk_live_99999",
        "signature_part",
        "MIIEvAIBADANBgkqhkiG9w0BAQEF",
    ] {
        assert!(!output.contains(leaked), "last_output leaked {leaked}: {output}");
        assert!(!detail.contains(leaked), "incident detail leaked {leaked}: {detail}");
        assert!(!alert_detail.contains(leaked), "alert detail leaked {leaked}: {alert_detail}");
    }
    assert!(output.contains("Bearer [REDACTED]"), "{output}");
    assert!(output.contains("://[REDACTED]@"), "{output}");
    assert!(alert_detail.contains("Bearer [REDACTED]"), "{alert_detail}");

    // json_equals mismatch with a long secret-bearing string is also redacted and clipped.
    let (app, _) = server(vec![dedao_job()]);
    let long_secret = format!("err Bearer topsecret-xyz {}", "a".repeat(200));
    let body = serde_json::json!({ "ok": long_secret, "total": 310, "errors": 0 }).to_string();
    let (code, res) = call(
        &app,
        "POST",
        "/api/ping/dedao-daily",
        Some(SHARED_PING_TOKEN),
        Some(body.into_bytes()),
    )
    .await;
    assert_eq!((code, res["status"].as_str()), (StatusCode::OK, Some("failed")));
    let err = res["error"].as_str().unwrap();
    assert!(!err.contains("topsecret-xyz"), "json_equals error leaked secret: {err}");
    assert!(err.contains("Bearer [REDACTED]"), "{err}");
    assert!(err.len() < 160, "json_equals error should be clipped: {err}");

    let (_, alerts) = call(&app, "GET", "/api/alerts", Some(READER_TOKEN), None).await;
    let detail = alerts["alerts"][0]["detail"].as_str().unwrap();
    assert!(!detail.contains("topsecret-xyz"), "alert detail leaked secret: {detail}");

    let (_, tl) =
        call(&app, "GET", "/api/timeline?host=x&since=6h", Some(READER_TOKEN), None).await;
    assert!(
        tl["entries"].as_array().unwrap().iter().any(|e| e["subject"] == "job:dedao-daily"),
        "app-linked job incidents appear on their host's timeline"
    );
}

#[test]
fn server_restart_preserves_first_seen_and_overdue_timer() {
    let dir = std::env::temp_dir().join(format!(
        "skym-jobs-restart-{}-{}",
        std::process::id(),
        Timestamp::now().as_nanosecond()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("skym.db");
    let cfg = vec![backup_job()];
    let t0: Timestamp = "2026-12-18T00:00:00Z".parse().unwrap();
    let hrs = SignedDuration::from_hours;
    let mins = SignedDuration::from_mins;

    // First server lifetime: seeds first_seen = t0.
    {
        let mut c = db::open(&db_path).unwrap();
        jobs_once(&mut c, &cfg, t0).unwrap();
        assert_eq!(
            skym_server::store::jobs::get(&c, "chat-backup").unwrap().unwrap().first_seen,
            t0
        );
    }

    // Simulated server restart 12 hours later: first_seen must NOT be rewritten to t0 + 12h.
    {
        let mut c = db::open(&db_path).unwrap();
        jobs_once(&mut c, &cfg, t0 + hrs(12)).unwrap();
        let row = skym_server::store::jobs::get(&c, "chat-backup").unwrap().unwrap();
        assert_eq!(row.first_seen, t0, "restart must keep original first_seen");
        assert!(skym_server::store::incidents::active_jobs(&c).unwrap().is_empty());

        // 24h + 16m from original t0 (only 12h16m after restart): still goes overdue on original timer.
        jobs_once(&mut c, &cfg, t0 + hrs(24) + mins(16)).unwrap();
        let active = skym_server::store::incidents::active_jobs(&c).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].code, skym_core::rules::IncidentCode::JobMissed);

        // Succeed at t0 + 25h, then restart again: last_ok_at and first_seen both survive.
        let t_ok = t0 + hrs(25);
        assert!(job_ping(&mut c, &cfg[0], 0, false, b"ok", t_ok).unwrap().ok);
    }

    {
        let mut c = db::open(&db_path).unwrap();
        let t_ok = t0 + hrs(25);
        jobs_once(&mut c, &cfg, t_ok + hrs(12)).unwrap();
        let row = skym_server::store::jobs::get(&c, "chat-backup").unwrap().unwrap();
        assert_eq!((row.first_seen, row.last_ok_at), (t0, Some(t_ok)));
        assert!(skym_server::store::incidents::active_jobs(&c).unwrap().is_empty());
        jobs_once(&mut c, &cfg, t_ok + hrs(24) + mins(16)).unwrap();
        assert_eq!(skym_server::store::incidents::active_jobs(&c).unwrap().len(), 1);
    }

    std::fs::remove_dir_all(&dir).unwrap();
}
