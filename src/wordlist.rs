//! Wordlist loader with sanitization, DNS label validation, deduplication,
//! and a built-in fallback wordlist for demo/quick scans.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Built-in compact wordlist used in `--demo` mode or when no wordlist file is present.
pub const BUILTIN_WORDLIST: &[&str] = &[
    "www", "mail", "api", "dev", "staging", "test", "blog", "admin", "portal", "vpn",
    "ns1", "ns2", "cdn", "auth", "git", "status", "metrics", "webmail", "smtp", "imap",
    "pop", "ftp", "ssh", "remote", "shop", "store", "app", "mobile", "m", "docs",
    "help", "support", "forum", "community", "wiki", "intranet", "internal", "corp",
    "sso", "login", "oauth", "id", "accounts", "billing", "pay", "checkout", "dashboard",
    "console", "panel", "monitor", "grafana", "prometheus", "kibana", "logs", "sentry",
    "ci", "cd", "jenkins", "gitlab", "registry", "docker", "k8s", "kube", "edge",
    "proxy", "gateway", "lb", "waf", "dns", "mx", "mx1", "mx2", "relay", "autodiscover",
    "calendar", "chat", "slack", "meet", "video", "media", "static", "assets", "img",
    "images", "files", "download", "downloads", "uploads", "backup", "backups", "db",
    "sql", "mysql", "postgres", "redis", "mongo", "elastic", "search", "graphql", "ws",
    "wss", "socket", "stream", "events", "webhooks", "hooks", "sandbox", "qa", "uat",
    "preprod", "prod", "beta", "alpha", "canary", "v1", "v2", "v3", "legacy", "old",
    "new", "demo", "lab", "labs", "research", "ai", "ml", "data", "analytics", "bi",
    "crm", "erp", "hr", "jobs", "careers", "press", "news", "ir", "investors", "legal",
    "security", "sec", "trust", "compliance", "vault", "secrets", "kms", "ca", "pki",
    "ntp", "syslog", "snmp", "ldap", "ad", "radius", "citrix", "rdp", "bastion", "jump",
];

#[derive(Debug, Clone)]
pub struct LoadedWordlist {
    pub entries: Vec<String>,
    pub skipped: usize,
    pub duplicates: usize,
    pub source_label: String,
}

pub fn load_wordlist(path: &Path) -> Result<LoadedWordlist> {
    let file =
        File::open(path).with_context(|| format!("failed to open wordlist '{}'", path.display()))?;
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    for line in reader.lines() {
        lines.push(line.with_context(|| format!("failed reading '{}'", path.display()))?);
    }
    Ok(sanitize_entries(lines, path.display().to_string()))
}

/// Resolve `path`, checking standard installed share locations when using default `names.txt`.
pub fn load_wordlist_with_fallback(path: &Path) -> Result<LoadedWordlist> {
    if path.exists() {
        return load_wordlist(path);
    }

    if path == Path::new("names.txt") {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join("names.txt"));
            candidates.push(dir.join("../share/dnssearch/names.txt"));
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            candidates.push(PathBuf::from(xdg).join("dnssearch/names.txt"));
        }
        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(home).join(".local/share/dnssearch/names.txt"));
        }
        candidates.push(PathBuf::from("/usr/local/share/dnssearch/names.txt"));
        candidates.push(PathBuf::from("/usr/share/dnssearch/names.txt"));

        for candidate in candidates {
            if candidate.exists() {
                return load_wordlist(&candidate);
            }
        }
    }

    load_wordlist(path)
}

pub fn builtin_wordlist() -> LoadedWordlist {
    sanitize_entries(
        BUILTIN_WORDLIST.iter().map(|s| (*s).to_string()),
        "built-in (160 common subdomains)".to_string(),
    )
}

pub fn sanitize_entries<I>(iter: I, source_label: String) -> LoadedWordlist
where
    I: IntoIterator<Item = String>,
{
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped = 0usize;
    let mut duplicates = 0usize;

    for raw in iter {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            skipped += 1;
            continue;
        }
        let cleaned = trimmed.trim_matches('.').to_ascii_lowercase();
        if !is_valid_sub_prefix(&cleaned) {
            skipped += 1;
            continue;
        }
        if seen.insert(cleaned.clone()) {
            entries.push(cleaned);
        } else {
            duplicates += 1;
        }
    }

    LoadedWordlist {
        entries,
        skipped,
        duplicates,
        source_label,
    }
}

fn is_valid_sub_prefix(sub: &str) -> bool {
    if sub.is_empty() || sub.len() > 200 {
        return false;
    }
    sub.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_deduplicates_and_filters_invalid() {
        let raw = vec![
            "  WWW ".into(),
            "www".into(),
            "# comment".into(),
            "".into(),
            "api.v2.".into(),
            "-invalid".into(),
            "bad space".into(),
            "mail".into(),
        ];
        let loaded = sanitize_entries(raw, "test".into());
        assert_eq!(loaded.entries, vec!["www", "api.v2", "mail"]);
        assert_eq!(loaded.duplicates, 1);
        assert_eq!(loaded.skipped, 4);
    }
}
