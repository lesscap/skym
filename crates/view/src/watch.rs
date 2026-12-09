//! `skym-view watch`: one check. Reads the alerts, prints what changed since the last check as
//! JSON lines, keeps its state in `~/.local/state/skym/watch.json`, and exits. Not reaching
//! the server is a change too (`source_down`), so a check that ran is a success.

use crate::api::{Client, FetchError};
use crate::watch_diff::{State, diff};
use anyhow::Context;
use jiff::Timestamp;
use std::io::Write;
use std::path::{Path, PathBuf};

pub async fn run(client: &Client) -> anyhow::Result<()> {
    let path = state_path()?;
    let prev = read(&path)?;
    let fetched = client.alerts(prev.last_check).await.map_err(|e| reason(&e));
    if let Err(why) = &fetched {
        eprintln!("warning: cannot read the alerts: {why}");
    }
    let (events, next) = diff(&prev, fetched.as_ref().map_err(String::as_str), Timestamp::now());
    let mut out = std::io::stdout().lock();
    for event in &events {
        writeln!(out, "{}", serde_json::to_string(event)?)?;
    }
    out.flush()?;
    // Written after printing: a failed write tells the same changes again, never loses them.
    write(&path, &next)
}

fn reason(e: &FetchError) -> String {
    match e {
        FetchError::Unauthorized => "the reader token is refused".into(),
        FetchError::Unreachable(why) | FetchError::Bad(why) => why.clone(),
    }
}

fn state_path() -> anyhow::Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(Path::new(&home).join(".local/state/skym/watch.json"))
}

/// The last check's state; none yet is a first check, which tells every open alert.
fn read(path: &Path) -> anyhow::Result<State> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).with_context(|| format!("{}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Replaces the state whole, so a check cut short leaves the previous one.
fn write(path: &Path, state: &State) -> anyhow::Result<()> {
    let dir = path.parent().context("the state file has no directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(state)?)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))
}
