# Query API

The API `skym-server` offers to AI agents and to `skym-view`. It is read-only. Reports from hosts use a separate endpoint described in the [report protocol](report-protocol.md).

## Design

- **One call per question.** Each of the reader's questions (see the [domain model](domain-model.md)) is answered by one endpoint.
- **Bounded responses.** The overview carries status and counts, not facts. Lists have a default limit and return `truncated: true` when cut.
- **Links to drill down.** Objects carry `links` to the endpoints that explain them (`host`, `workload`, `timeline`, `exceptions`, `incidents`), so an agent rarely builds URLs itself.
- **Self-describing.** `GET /api` lists every endpoint with its purpose and parameters.
- **Two forms of time.** Absolute timestamps (`opened_at`, RFC 3339) and durations (`open_for: "3h12m"`). Durations let an agent tell new problems from chronic ones at a glance. `open_for` is how long skym has seen a problem: compare it with the host's `observed_since`. An incident's `since`, when present, is when the problem really began (a stopped workload: when it stopped), which may predate skym.
- **Read-only.** Muting lives in the server configuration. A leaked reader token can read but not change anything.

## Authentication

```http
Authorization: Bearer <reader token>
```

Reader tokens are configured on the server. Every reader token sees everything; there are several so that each person or agent has its own, can be told apart in the server log, and can be revoked alone.

```toml
[[readers]]
name = "alice"
token_sha256 = "…"

[[readers]]
name = "ops-agent"
token_sha256 = "…"
```

`skym-server token` prints a new random token and the hash to configure. The server stores only token hashes. It logs the reader `name` and path of each request at `debug` level (`RUST_LOG=skym_server=debug`). Host tokens can only call `POST /api/report`, pinger tokens (`[[pingers]]`) can only call `POST /api/ping/{job}[/fail]`, and reader tokens cannot write.

## Endpoints

| Endpoint | Question | Returns |
| --- | --- | --- |
| `GET /api` | How do I use this? | Endpoint descriptions |
| `GET /api/overview` | Where is something wrong right now? | `problems`: every open, unmuted incident, worst and oldest first, each with its application (`app`, else it is its host's own); `hosts`: every host with its status, last report age, load, memory, disks and applications, most urgent first |
| `GET /api/alerts` | What is worth alerting someone about? | Open, unmuted incidents that alert: `CERT_EXPIRING`, warn or critical, and any other critical one; with `since`, also those that reached critical and resolved since then. See [alerts](#alerts) |
| `GET /api/apps` | Which applications exist, where, and are they up? | Every application (compose project, or lone container or systemd unit) with its name, environment, note, status, URLs, open incidents (including its host's `HEARTBEAT_LOST`), its `workloads` (image, run state, restart policy, ports, memory against its limit, CPUs kept busy as `cpu_cores`, restarts in the last hour), its latest `deploys` (up to 10 within the last 30 days), `exceptions_1h` (excluding `_PROTOCOL_ERROR`) and `tags` (its host's and its own); most urgent first |
| `GET /api/apps/{host}/{project}` | What is this application, and how is it? | The application and its workloads; lone containers and systemd units at `/api/apps/{host}/{project}/{service}` |
| `GET /api/hosts` | Which hosts are there, and how loaded? | The overview's `hosts`: also the system (`os`, `kernel`, `arch`, `cpu_count`, `boot_time`, `docker_version`, `agent_version`), the address it reports from (`ip`), its `tags`, how busy its CPUs were (`cpu_percent`, `iowait_percent`, `steal_percent`: shares of all CPUs since the previous report), its network traffic (`net_rx_bytes_per_s`, `net_tx_bytes_per_s`, physical interfaces only), what it uses beyond its workloads (`other_cpu_cores`, `other_memory_bytes`: busy CPUs and memory less what the running workloads of its latest report use, never below zero, a workload without a reading counting as none; the memory is a lower bound, as workloads' page cache is not in the host's used memory) and every disk's size, free space and inodes |
| `GET /api/hosts/{host}` | What is going on with this host? | Facts, state, its applications, workloads with their status, open incidents |
| `GET /api/hosts/{host}/workloads/{project}/{service}` | What is going on with this application? | Facts, state, recent exception groups, recent events |
| `GET /api/timeline` | When did it start, and what else happened? | Incident changes (including endpoint incidents of that host's applications when `workload` is omitted) and events, merged and sorted by time |
| `GET /api/incidents` | Incident history | Incidents |
| `GET /api/exceptions` | Exception groups, including business failures | Exception groups |
| `GET /api/jobs` | Are periodic jobs reporting on time and passing? | Every configured periodic job: schedule, last ok/fail, exit code, error, output snippet, next due time, incidents |
| `POST /api/ping/{job}` | Report a periodic job run (pinger token) | `{"status": "ok"}` or `{"status": "failed", "error": "…"}`; takes `?exit_code=N` (default `0`) and up to 16 KiB body (JSON for `json_*` checks or plain-text summary; stored output is redacted and clipped to 2 KiB). `POST /api/ping/{job}/fail` forces failure |
| `GET /healthz` | Is the server up? | `ok`, no authentication |

`{project}` is `-` for containers outside compose. Compose project names cannot be `-`, so there is no collision.

Applications are discovered from the workloads hosts report; the configuration may describe them (`name`, `env`, `note`) and give them URLs to probe. Every probed URL belongs to an application; one that runs where skym does not watch is an external application, `external/<name>`. A configured container application of which its host lists no container opens `APP_MISSING`.

Every incident says what it belongs to, which is where to look next:

| Subject | `app` | Look at |
| --- | --- | --- |
| `workload:` | its application | the workload (`links.workload`) |
| `endpoint:`, `app:` | its application | the application (`links.app`) |
| `job:` | its application, if configured | the jobs list (`links.job`) |
| `host:`, `mount:` | none: the host's own | the host (`links.host`) |

An incident about a workload carries that workload's summary (`workload`: image, ports, memory, restarts, a failing healthcheck's output), so a reader can explain it without another call. `observed_since` on an incident is when skym started watching its subject (its host, or its URL's first probe): an incident opened about then may be older.

### Parameters

| Endpoint | Parameters |
| --- | --- |
| `alerts` | `since`: also the critical incidents resolved since then (none by default) |
| `timeline` | `host` (required), `workload` (`project/service`), `since` (default `6h`), `limit` |
| `incidents` | `status` (`open` \| `resolved`, default `open`), `host`, `code`, `since`, `include_muted` (default `false`), `limit` |
| `exceptions` | `host` (required), `workload`, `class` (`application` \| `business`), `since` (default `1h`), `limit` |

`since` takes a duration (`15m`, `6h`, `7d`) or an RFC 3339 timestamp. For `incidents` it applies to resolved ones only (default `24h`); open incidents are listed whatever their age. `limit` defaults to 100, at most 1000.

### Status

`ok`, `warn`, `critical`, or `unknown` for a configured host that never reported. Only `warn` and `critical` incidents count; `info` incidents (hygiene) are listed, and counted in each host's `info_count`. Hosts are listed by urgency: critical, then unknown, then warn, then ok; so are applications. An application's URL is `unknown` until first probed and when not probed for three report intervals. Muted incidents never count towards a status. `incidents` lists them only with `include_muted=true`; host and workload views include them with `muted: true`; the overview leaves them out and counts them in `muted_count`.

### Lists and timeline

`incidents`, `exceptions` and `timeline` return `{ "incidents" | "exceptions" | "entries": [...], "truncated": bool }`. Timeline entries are flat, with a `type`: `incident_opened`, `incident_reopened`, `incident_resolved`, `severity_changed`, or `event` with the event under `event` (it carries its own `type`, such as `deployed`).

## Overview response

```json
{
  "ts": "2026-10-01T06:30:00Z",
  "status": "critical",
  "problems": [
    {
      "code": "CRASH_LOOP",
      "severity": "critical",
      "subject": "workload:web-1/shop/search",
      "app": "web-1/shop",
      "opened_at": "2026-10-01T06:05:00Z",
      "open_for": "25m",
      "observed_since": "2026-09-01T08:00:00Z",
      "detail": "12 restarts in the last hour",
      "links": {
        "app": "/api/apps/web-1/shop",
        "workload": "/api/hosts/web-1/workloads/shop/search",
        "timeline": "/api/timeline?host=web-1&workload=shop/search&since=6h"
      }
    },
    {
      "code": "DISK_FILLING",
      "severity": "warn",
      "subject": "mount:web-1:/data",
      "app": null,
      "opened_at": "2026-10-01T04:00:00Z",
      "open_for": "2h30m",
      "detail": "full in ~6d",
      "links": { "host": "/api/hosts/web-1" }
    }
  ],
  "hosts": [
    {
      "id": "web-1",
      "status": "critical",
      "last_report_ago": "40s",
      "observed_since": "2026-09-01T08:00:00Z",
      "load_1m": 1.3,
      "cpu_percent": 23.4,
      "iowait_percent": 4.0,
      "net_rx_bytes_per_s": 1200000,
      "net_tx_bytes_per_s": 310000,
      "memory_used_bytes": 9800000000,
      "memory_total_bytes": 31000000000,
      "disks": [
        { "path": "/", "used_percent": 36, "filling": false },
        { "path": "/data", "used_percent": 44, "filling": true }
      ],
      "apps": 12,
      "apps_in_trouble": 1,
      "links": { "host": "/api/hosts/web-1" }
    }
  ],
  "muted_count": 2
}
```

`hosts` also carry each host's own open incidents (`incidents`, `info_count`). The per-customer grouping (`customers`) is gone: hosts and applications carry `tags` instead.

## Alerts

`GET /api/alerts` says what deserves someone's attention now, so that a watcher calling it every minute needs no rules of its own. It keeps no state: the same incidents always give the same alerts.

- An open `CERT_EXPIRING` alerts as soon as it opens, warn (30 days ahead) or critical (7 days).
- Any other incident alerts once open and critical. It opened after its confirming matches (2 for most codes), so a single failed probe never alerts.
- Other warnings (a filling disk) and `info` do not alert; nor do pending or muted incidents (muted as in the overview).
- With `since` (a duration or an RFC 3339 timestamp), incidents that reached critical and resolved since then are listed too, with their `resolved_at` and peak severity: a problem that came and went between two calls is not missed.

```json
{
  "ts": "2026-12-09T12:00:00Z",
  "alerts": [
    {
      "id": "1842",
      "severity": "warn",
      "code": "CERT_EXPIRING",
      "subject": "endpoint:https://shop.example.com/",
      "app": "web-1/shop",
      "detail": "certificate expires 2027-01-07 (in 29d)",
      "opened_at": "2026-12-09T11:58:00Z",
      "link": "/api/apps/web-1/shop"
    }
  ]
}
```

`id` is the incident's: the same for as long as it lasts, and when it reopens. `ts` is the server's time of the answer; pass it as the next call's `since` and the caller's clock does not matter. `link` is where to read more: the workload, else the application, else the host. Alerts are worst first, then oldest first. `skym-view watch` turns these answers into changes (see the [CLI](cli.md#skym-view-watch)).

## Errors

```json
{ "error": "not_found", "message": "host 'z' is unknown" }
```

| HTTP status | `error` |
| --- | --- |
| 400 | `bad_request` |
| 401 | `unauthorized` |
| 404 | `not_found` |
| 500 | `internal` |

Two responses do not use this shape yet: unknown paths (404) and report bodies over the size limit (413) answer with plain text.

## Compatibility

The API has no version prefix. It follows the [evolution](architecture.md#evolution) rules: endpoints, fields and parameters are only added; clients ignore fields they do not know, and read enum values they do not know (a new incident code, severity or status) as `UNKNOWN` / `unknown`. A subject of a kind they do not know (a prefix other than `host:`, `workload:`, `mount:`, `endpoint:`, `app:`) is kept as it is.
