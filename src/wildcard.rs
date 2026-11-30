//! Multi-probe, order-independent DNS wildcard detection.
//!
//! Fixes the classic `reflect.DeepEqual` bug where round-robin DNS responses
//! return the same wildcard IP set in different orders.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::dns::{DnsClient, RecordData, RecordType};

const PROBE_COUNT: usize = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WildcardProfile {
    pub detected: bool,
    pub a_ips: BTreeSet<Ipv4Addr>,
    pub aaaa_ips: BTreeSet<Ipv6Addr>,
    pub cnames: BTreeSet<String>,
    pub txts: BTreeSet<String>,
}

impl WildcardProfile {
    pub fn summary(&self) -> String {
        if !self.detected {
            return "None detected".to_string();
        }
        let mut parts = Vec::new();
        if !self.a_ips.is_empty() {
            let ips: Vec<String> = self.a_ips.iter().map(ToString::to_string).collect();
            parts.push(format!("A=[{}]", ips.join(", ")));
        }
        if !self.aaaa_ips.is_empty() {
            let ips: Vec<String> = self.aaaa_ips.iter().map(ToString::to_string).collect();
            parts.push(format!("AAAA=[{}]", ips.join(", ")));
        }
        if !self.cnames.is_empty() {
            let cs: Vec<&str> = self.cnames.iter().map(String::as_str).collect();
            parts.push(format!("CNAME=[{}]", cs.join(", ")));
        }
        if !self.txts.is_empty() {
            parts.push(format!("TXT({} entries)", self.txts.len()));
        }
        parts.join(" ")
    }

    /// Returns `true` if a set of A records looks entirely like the detected wildcard pool.
    pub fn matches_a(&self, addrs: &[Ipv4Addr]) -> bool {
        !self.a_ips.is_empty()
            && !addrs.is_empty()
            && addrs.iter().all(|ip| self.a_ips.contains(ip))
    }

    pub fn matches_aaaa(&self, addrs: &[Ipv6Addr]) -> bool {
        !self.aaaa_ips.is_empty()
            && !addrs.is_empty()
            && addrs.iter().all(|ip| self.aaaa_ips.contains(ip))
    }

    pub fn matches_cname(&self, cname: &str) -> bool {
        !self.cnames.is_empty() && self.cnames.contains(&cname.to_ascii_lowercase())
    }

    pub fn matches_txt(&self, txts: &[String]) -> bool {
        !self.txts.is_empty()
            && !txts.is_empty()
            && txts.iter().all(|t| self.txts.contains(t))
    }
}

/// Probe `domain` with multiple random non-existent labels across enabled record types.
pub async fn detect_wildcard(
    client: &DnsClient,
    domain: &str,
    record_types: &[RecordType],
) -> WildcardProfile {
    let mut profile = WildcardProfile::default();

    let probe_types: Vec<RecordType> = record_types
        .iter()
        .copied()
        .filter(|rt| {
            matches!(
                rt,
                RecordType::A | RecordType::Aaaa | RecordType::Cname | RecordType::Txt
            )
        })
        .collect();

    for _ in 0..PROBE_COUNT {
        let label = random_hex_label();
        let probe_host = format!("{label}.{domain}");

        for &rtype in &probe_types {
            if let Ok(outcome) = client.lookup(&probe_host, rtype).await {
                for rec in outcome.records {
                    match rec {
                        RecordData::A(ip) => {
                            profile.a_ips.insert(ip);
                            profile.detected = true;
                        }
                        RecordData::Aaaa(ip) => {
                            profile.aaaa_ips.insert(ip);
                            profile.detected = true;
                        }
                        RecordData::Cname(target) => {
                            let clean = target.trim_end_matches('.').to_ascii_lowercase();
                            if clean != probe_host.to_ascii_lowercase() {
                                profile.cnames.insert(clean);
                                profile.detected = true;
                            }
                        }
                        RecordData::Txt(text) => {
                            profile.txts.insert(text);
                            profile.detected = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    profile
}

fn random_hex_label() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rotated_wildcard_ip_sets() {
        let mut profile = WildcardProfile {
            detected: true,
            ..Default::default()
        };
        profile.a_ips.insert(Ipv4Addr::new(192, 0, 2, 1));
        profile.a_ips.insert(Ipv4Addr::new(192, 0, 2, 2));

        // Same IPs in reversed order -> still matched!
        assert!(profile.matches_a(&[
            Ipv4Addr::new(192, 0, 2, 2),
            Ipv4Addr::new(192, 0, 2, 1),
        ]));
        // Subset of rotating pool -> matched!
        assert!(profile.matches_a(&[Ipv4Addr::new(192, 0, 2, 2)]));
        // Real distinct IP -> NOT matched!
        assert!(!profile.matches_a(&[Ipv4Addr::new(93, 184, 216, 34)]));
        // Mixed with a real IP -> NOT matched!
        assert!(!profile.matches_a(&[
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(93, 184, 216, 34),
        ]));
    }
}
