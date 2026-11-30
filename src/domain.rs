//! Domain normalization and optional apex (TLD+1) extraction.

/// Common two-part public suffixes handled cleanly without external PSL dependencies.
const TWO_PART_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.in", "net.in", "org.in", "gov.in",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "gov.za",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "com.sg", "com.hk", "com.tw", "co.kr", "com.tr", "com.ar",
];

/// Normalize user-supplied domain input:
/// strips URL schemes (`http://`, `https://`), paths, ports, surrounding whitespace,
/// leading/trailing dots, and lowercases.
pub fn normalize_domain(raw: &str, force_tld: bool) -> Result<String, String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }

    // Strip path/query/fragment
    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }

    // Strip optional port (for host:port)
    if let Some((host, port)) = s.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        s = host.to_string();
    }

    let cleaned = s.trim_matches('.').to_string();
    if cleaned.is_empty() || !cleaned.contains('.') {
        return Err(format!("invalid domain '{raw}'"));
    }

    for label in cleaned.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid label '{label}' in domain '{raw}'"));
        }
    }

    if force_tld {
        Ok(extract_apex(&cleaned))
    } else {
        Ok(cleaned)
    }
}

fn extract_apex(domain: &str) -> String {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() <= 2 {
        return domain.to_string();
    }

    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if TWO_PART_SUFFIXES.contains(&last_two.as_str()) && parts.len() >= 3 {
        format!("{}.{last_two}", parts[parts.len() - 3])
    } else {
        last_two
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_dots() {
        assert_eq!(
            normalize_domain("https://Sub.Example.COM:443/path?x=1", false).unwrap(),
            "sub.example.com"
        );
        assert_eq!(
            normalize_domain("  example.com.  ", false).unwrap(),
            "example.com"
        );
    }

    #[test]
    fn extracts_apex_with_two_part_tlds() {
        assert_eq!(
            normalize_domain("a.b.example.com", true).unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_domain("a.b.example.co.uk", true).unwrap(),
            "example.co.uk"
        );
    }

    #[test]
    fn rejects_bad_domains() {
        assert!(normalize_domain("", false).is_err());
        assert!(normalize_domain("localhost", false).is_err());
        assert!(normalize_domain("bad..domain.com", false).is_err());
    }
}
