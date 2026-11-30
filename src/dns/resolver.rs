//! Async Tokio DNS client supporting custom resolvers, `/etc/resolv.conf`,
//! UDP with automatic TCP fallback, retries, and an in-process mock server for `--demo` & tests.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rand::Rng;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::wire::{
    DnsResponse, MxRecord, RecordData, RecordType, ResponseCode, WireError, decode_query_question,
    decode_response, encode_query, encode_response,
};

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("NXDOMAIN")]
    NxDomain,
    #[error("DNS server returned {0:?}")]
    ServerError(ResponseCode),
    #[error("DNS query timed out")]
    Timeout,
    #[error("DNS wire error: {0}")]
    Wire(#[from] WireError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no DNS resolvers configured")]
    NoResolvers,
}

#[derive(Debug, Clone)]
pub struct QueryOutcome {
    pub records: Vec<RecordData>,
    pub latency: Duration,
}

#[derive(Debug, Clone)]
pub struct DnsClient {
    resolvers: Arc<Vec<SocketAddr>>,
    next_idx: Arc<AtomicUsize>,
    timeout: Duration,
    retries: usize,
}

impl DnsClient {
    pub fn new(resolvers: Vec<SocketAddr>, query_timeout: Duration, retries: usize) -> Result<Self, DnsError> {
        if resolvers.is_empty() {
            return Err(DnsError::NoResolvers);
        }
        Ok(Self {
            resolvers: Arc::new(resolvers),
            next_idx: Arc::new(AtomicUsize::new(0)),
            timeout: query_timeout,
            retries,
        })
    }

    pub fn resolvers(&self) -> &[SocketAddr] {
        &self.resolvers
    }

    fn pick_resolver(&self) -> SocketAddr {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed) % self.resolvers.len();
        self.resolvers[idx]
    }

    /// Perform a DNS lookup for `domain` and `qtype` with timeout and retry rotation.
    pub async fn lookup(&self, domain: &str, qtype: RecordType) -> Result<QueryOutcome, DnsError> {
        let start = Instant::now();
        let mut last_err = DnsError::Timeout;

        for _attempt in 0..=self.retries {
            let resolver = self.pick_resolver();
            let id: u16 = rand::rng().random();
            let packet = encode_query(id, domain, qtype)?;

            match self.exchange_udp(resolver, id, &packet).await {
                Ok(mut resp) => {
                    if resp.truncated
                        && let Ok(tcp_resp) = self.exchange_tcp(resolver, id, &packet).await
                    {
                        resp = tcp_resp;
                    }

                    match resp.rcode {
                        ResponseCode::NoError => {
                            let records = resp.answers.into_iter().map(|a| a.data).collect();
                            return Ok(QueryOutcome {
                                records,
                                latency: start.elapsed(),
                            });
                        }
                        ResponseCode::NxDomain => return Err(DnsError::NxDomain),
                        other => {
                            last_err = DnsError::ServerError(other);
                        }
                    }
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    async fn exchange_udp(
        &self,
        resolver: SocketAddr,
        expected_id: u16,
        query: &[u8],
    ) -> Result<DnsResponse, DnsError> {
        let bind_addr: SocketAddr = match resolver {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };

        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(resolver).await?;
        sock.send(query).await?;

        let mut buf = [0u8; 4096];
        let n = timeout(self.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| DnsError::Timeout)??;

        let resp = decode_response(&buf[..n])?;
        if resp.id != expected_id {
            return Err(DnsError::Wire(WireError::InvalidName(
                "mismatched transaction ID".into(),
            )));
        }
        Ok(resp)
    }

    async fn exchange_tcp(
        &self,
        resolver: SocketAddr,
        expected_id: u16,
        query: &[u8],
    ) -> Result<DnsResponse, DnsError> {
        let mut stream = timeout(self.timeout, TcpStream::connect(resolver))
            .await
            .map_err(|_| DnsError::Timeout)??;

        let len_prefix = (query.len() as u16).to_be_bytes();
        timeout(self.timeout, async {
            stream.write_all(&len_prefix).await?;
            stream.write_all(query).await?;
            let mut resp_len_buf = [0u8; 2];
            stream.read_exact(&mut resp_len_buf).await?;
            let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
            let mut resp_buf = vec![0u8; resp_len];
            stream.read_exact(&mut resp_buf).await?;
            Ok::<Vec<u8>, std::io::Error>(resp_buf)
        })
        .await
        .map_err(|_| DnsError::Timeout)??
        .pipe(|buf| {
            let resp = decode_response(&buf)?;
            if resp.id != expected_id {
                return Err(DnsError::Wire(WireError::InvalidName(
                    "mismatched TCP transaction ID".into(),
                )));
            }
            Ok(resp)
        })
    }
}

trait Pipe: Sized {
    fn pipe<F, R>(self, f: F) -> R
    where
        F: FnOnce(Self) -> R,
    {
        f(self)
    }
}
impl<T> Pipe for T {}

/// Parse comma-separated resolver specifications (`1.1.1.1`, `8.8.8.8:53`, `[2606:4700:4700::1111]:53`).
pub fn parse_resolvers(spec: &str) -> Vec<SocketAddr> {
    spec.split(',')
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(addr) = trimmed.parse::<SocketAddr>() {
                return Some(addr);
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Some(SocketAddr::new(ip, 53));
            }
            None
        })
        .collect()
}

/// Read system DNS resolvers from `/etc/resolv.conf`, falling back to Cloudflare + Google DNS.
pub fn parse_resolv_conf() -> Vec<SocketAddr> {
    let fallback = vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ];

    let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf") else {
        return fallback;
    };

    let parsed = parse_resolv_conf_str(&contents);
    if parsed.is_empty() { fallback } else { parsed }
}

pub fn parse_resolv_conf_str(contents: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("nameserver")
            && let Some(ip_str) = rest.split_whitespace().next()
            && let Ok(ip) = ip_str.parse::<IpAddr>()
        {
            out.push(SocketAddr::new(ip, 53));
        }
    }
    out
}

/// Lightweight in-process UDP DNS server for `--demo` mode and integration tests.
pub struct MockDnsServer {
    pub addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl MockDnsServer {
    /// Start a mock DNS server with explicit `(fqdn_lower, RecordType) -> Vec<RecordData>` records
    /// and optional wildcard records returned for any unknown subdomain under `wildcard_zone`.
    pub async fn start(
        zones: HashMap<(String, RecordType), Vec<RecordData>>,
        wildcard: Option<(String, Vec<RecordData>)>,
        simulated_delay: Duration,
    ) -> std::io::Result<Self> {
        let sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = sock.local_addr()?;

        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok((id, qname, qtype)) = decode_query_question(&buf[..n]) else {
                    continue;
                };
                if !simulated_delay.is_zero() {
                    tokio::time::sleep(simulated_delay).await;
                }

                let key = (qname.to_ascii_lowercase(), qtype);
                let (rcode, records) = if let Some(recs) = zones.get(&key) {
                    (ResponseCode::NoError, recs.clone())
                } else if let Some((ref wc_domain, ref wc_recs)) = wildcard {
                    let suffix = format!(".{}", wc_domain.to_ascii_lowercase());
                    if qname.to_ascii_lowercase().ends_with(&suffix) {
                        let matching: Vec<RecordData> = wc_recs
                            .iter()
                            .filter(|r| record_matches_type(r, qtype))
                            .cloned()
                            .collect();
                        if matching.is_empty() {
                            (ResponseCode::NoError, Vec::new())
                        } else {
                            (ResponseCode::NoError, matching)
                        }
                    } else {
                        (ResponseCode::NxDomain, Vec::new())
                    }
                } else {
                    (ResponseCode::NxDomain, Vec::new())
                };

                if let Ok(resp) = encode_response(id, &qname, qtype, rcode, &records) {
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
        });

        Ok(Self { addr, handle })
    }

    /// Build a rich, realistic demo zone for `demo.local` (including a wildcard trap!).
    pub async fn start_demo(base_domain: &str) -> std::io::Result<Self> {
        let d = base_domain.to_ascii_lowercase();
        let mut zones: HashMap<(String, RecordType), Vec<RecordData>> = HashMap::new();

        let entries: &[(&str, &[RecordData])] = &[
            (
                "www",
                &[
                    RecordData::A(Ipv4Addr::new(93, 184, 216, 34)),
                    RecordData::Aaaa(Ipv6Addr::new(0x2606, 0x2800, 0x220, 0x1, 0x248, 0x1893, 0x25c8, 0x1946)),
                ],
            ),
            (
                "api",
                &[
                    RecordData::A(Ipv4Addr::new(104, 18, 22, 46)),
                    RecordData::A(Ipv4Addr::new(104, 18, 23, 46)),
                    RecordData::Cname("api-gateway.edge.net".into()),
                    RecordData::Txt("v=api2 env=prod region=us-east".into()),
                ],
            ),
            (
                "mail",
                &[
                    RecordData::A(Ipv4Addr::new(198, 51, 100, 25)),
                    RecordData::Mx(MxRecord {
                        preference: 10,
                        exchange: format!("mx1.{d}"),
                    }),
                    RecordData::Txt("v=spf1 ip4:198.51.100.0/24 -all".into()),
                ],
            ),
            (
                "ns1",
                &[
                    RecordData::A(Ipv4Addr::new(198, 51, 100, 53)),
                    RecordData::Ns(format!("ns1.{d}")),
                ],
            ),
            (
                "ns2",
                &[
                    RecordData::A(Ipv4Addr::new(198, 51, 100, 54)),
                    RecordData::Ns(format!("ns2.{d}")),
                ],
            ),
            (
                "vpn",
                &[
                    RecordData::A(Ipv4Addr::new(203, 0, 113, 10)),
                    RecordData::Txt("wireguard-gw-01".into()),
                ],
            ),
            (
                "blog",
                &[
                    RecordData::A(Ipv4Addr::new(185, 199, 108, 153)),
                    RecordData::Cname("ghost-pages.cdn.example".into()),
                ],
            ),
            (
                "staging",
                &[
                    RecordData::A(Ipv4Addr::new(10, 42, 8, 15)),
                    RecordData::Cname("elb-staging-01.internal".into()),
                    RecordData::Txt("canary=true build=2026.11".into()),
                ],
            ),
            (
                "admin",
                &[
                    RecordData::A(Ipv4Addr::new(203, 0, 113, 99)),
                    RecordData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0x85a3, 0, 0, 0, 0, 0x99)),
                ],
            ),
            (
                "cdn",
                &[
                    RecordData::A(Ipv4Addr::new(13, 224, 161, 14)),
                    RecordData::A(Ipv4Addr::new(13, 224, 161, 88)),
                    RecordData::Cname("d111111abcdef8.cloudfront.net".into()),
                ],
            ),
            (
                "auth",
                &[
                    RecordData::A(Ipv4Addr::new(104, 18, 99, 12)),
                    RecordData::Txt("oidc-issuer=https://auth.demo.local".into()),
                ],
            ),
            (
                "dev",
                &[
                    RecordData::A(Ipv4Addr::new(192, 0, 2, 44)),
                    RecordData::Cname("dev-cluster.k8s.local".into()),
                ],
            ),
            (
                "portal",
                &[
                    RecordData::A(Ipv4Addr::new(198, 51, 100, 80)),
                    RecordData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x80)),
                ],
            ),
            (
                "git",
                &[
                    RecordData::A(Ipv4Addr::new(198, 51, 100, 22)),
                    RecordData::Txt("ssh-ed25519 fingerprint=SHA256:demo".into()),
                ],
            ),
            (
                "status",
                &[
                    RecordData::A(Ipv4Addr::new(104, 16, 132, 229)),
                    RecordData::Cname("stats.uptimerobot.com".into()),
                ],
            ),
            (
                "metrics",
                &[
                    RecordData::A(Ipv4Addr::new(10, 42, 99, 5)),
                    RecordData::Txt("prometheus=v3".into()),
                ],
            ),
        ];

        for (sub, recs) in entries {
            let fqdn = format!("{sub}.{d}");
            for rec in *recs {
                let rtype = record_type_of(rec);
                zones.entry((fqdn.clone(), rtype)).or_default().push(rec.clone());
            }
        }

        // Also simulate a catch-all wildcard record to showcase wildcard filtering!
        let wildcard = Some((d, vec![RecordData::A(Ipv4Addr::new(192, 0, 2, 254))]));

        Self::start(zones, wildcard, Duration::from_millis(2)).await
    }
}

impl Drop for MockDnsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn record_type_of(rec: &RecordData) -> RecordType {
    match rec {
        RecordData::A(_) => RecordType::A,
        RecordData::Aaaa(_) => RecordType::Aaaa,
        RecordData::Cname(_) => RecordType::Cname,
        RecordData::Txt(_) => RecordType::Txt,
        RecordData::Mx(_) => RecordType::Mx,
        RecordData::Ns(_) => RecordType::Ns,
    }
}

fn record_matches_type(rec: &RecordData, qtype: RecordType) -> bool {
    record_type_of(rec) == qtype
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resolv_conf_content() {
        let sample = "\
# comment
nameserver 127.0.0.53
nameserver 1.1.1.1 # inline comment
nameserver 2606:4700:4700::1111
search example.com
";
        let res = parse_resolv_conf_str(sample);
        assert_eq!(res.len(), 3);
        assert_eq!(res[0], "127.0.0.53:53".parse::<SocketAddr>().unwrap());
        assert_eq!(res[1], "1.1.1.1:53".parse::<SocketAddr>().unwrap());
        assert_eq!(
            res[2],
            "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn parses_custom_resolvers() {
        let res = parse_resolvers("1.1.1.1, 8.8.8.8:5353, invalid, [::1]:53");
        assert_eq!(res.len(), 3);
        assert_eq!(res[0], "1.1.1.1:53".parse::<SocketAddr>().unwrap());
        assert_eq!(res[1], "8.8.8.8:5353".parse::<SocketAddr>().unwrap());
        assert_eq!(res[2], "[::1]:53".parse::<SocketAddr>().unwrap());
    }
}
