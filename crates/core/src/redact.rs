//! Secret redaction shared by the agent (exception samples) and the server (job ping output).

use regex::Regex;
use std::sync::LazyLock;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

static REDACT: LazyLock<[(Regex, &str); 6]> = LazyLock::new(|| {
    [
        (
            re(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
            "[REDACTED]",
        ),
        (re(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[REDACTED]"),
        (re(r"(?i)\bbearer\s+\S+"), "Bearer [REDACTED]"),
        (re(r"(?i)\bauthorization\s*[:=]\s*basic\s+\S+"), "Authorization: Basic [REDACTED]"),
        (re(r"://[^/\s:@]+:[^/\s@]+@"), "://[REDACTED]@"),
        (
            re(
                r#"(?i)\b([A-Za-z0-9_]*?(?:password|passwd|pwd|secret(?:[_-]?key)?|token|api[_-]?key|access[_-]?key))(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"'&,;]+)"#,
            ),
            "$1$2[REDACTED]",
        ),
    ]
});

/// Replaces private keys, JWTs, Bearer/Basic auth, URL credentials and common secret fields.
pub fn redact(s: &str) -> String {
    REDACT.iter().fold(s.to_string(), |s, (r, with)| r.replace_all(&s, *with).into_owned())
}
