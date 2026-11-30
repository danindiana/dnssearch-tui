//! Command-line interface definition using `clap`.

use std::path::PathBuf;

use clap::{ArgAction, Parser};

use crate::dns::RecordType;
use crate::export::OutputFormat;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "dnssearch",
    version,
    about = "Fast async subdomain enumeration tool with an interactive Ratatui TUI",
    long_about = "dnssearch performs high-concurrency async DNS subdomain enumeration with multi-probe wildcard detection, custom resolvers, export formats, and an interactive Ratatui terminal dashboard."
)]
pub struct Cli {
    /// Base domain to enumerate (omit to launch the TUI target configuration modal)
    #[arg(short = 'd', long = "domain")]
    pub domain: Option<String>,

    /// Path to subdomain wordlist file (defaults to names.txt, or built-in list if missing)
    #[arg(short = 'w', long = "wordlist", default_value = "names.txt")]
    pub wordlist: PathBuf,

    /// Number of concurrent async workers
    #[arg(short = 'c', long = "consumers", default_value_t = 32)]
    pub consumers: usize,

    /// Comma-separated custom DNS resolvers (e.g. "1.1.1.1,8.8.8.8:53"). Defaults to /etc/resolv.conf
    #[arg(short = 'r', long = "resolvers")]
    pub resolvers: Option<String>,

    /// Query A (IPv4) records
    #[arg(long = "a", default_value_t = true, action = ArgAction::Set)]
    pub search_a: bool,

    /// Query AAAA (IPv6) records
    #[arg(long = "aaaa", default_value_t = false)]
    pub search_aaaa: bool,

    /// Query CNAME records
    #[arg(long = "cname", default_value_t = false)]
    pub search_cname: bool,

    /// Query TXT records
    #[arg(long = "txt", default_value_t = false)]
    pub search_txt: bool,

    /// Query MX records
    #[arg(long = "mx", default_value_t = false)]
    pub search_mx: bool,

    /// Query NS records
    #[arg(long = "ns", default_value_t = false)]
    pub search_ns: bool,

    /// Enable all supported record types (A, AAAA, CNAME, TXT, MX, NS)
    #[arg(long = "all", default_value_t = false)]
    pub all_records: bool,

    /// Extract apex domain (TLD+1) from the provided domain
    #[arg(long = "force-tld", default_value_t = false)]
    pub force_tld: bool,

    /// Per-query DNS timeout in milliseconds
    #[arg(long = "timeout", default_value_t = 2000)]
    pub timeout_ms: u64,

    /// Number of retries on timeout or transient DNS error
    #[arg(long = "retries", default_value_t = 1)]
    pub retries: usize,

    /// Optional rate limit in subdomain lookups per second
    #[arg(long = "rate-limit")]
    pub rate_limit: Option<u64>,

    /// Disable automatic wildcard DNS detection
    #[arg(long = "no-wildcard", default_value_t = false)]
    pub no_wildcard: bool,

    /// Disable interactive TUI and print plain streaming output (auto-enabled when stdout is not a TTY)
    #[arg(long = "no-tui", alias = "plain", default_value_t = false)]
    pub no_tui: bool,

    /// Export discovered results to file upon completion
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Export format (inferred from --output extension if omitted)
    #[arg(long = "format", value_enum)]
    pub format: Option<OutputFormat>,

    /// Run an offline self-contained demo against a local in-process mock DNS server (with wildcards!)
    #[arg(long = "demo", default_value_t = false)]
    pub demo: bool,
}

impl Cli {
    pub fn enabled_record_types(&self) -> Vec<RecordType> {
        if self.all_records || self.demo {
            return RecordType::ALL.to_vec();
        }
        let mut types = Vec::new();
        if self.search_a {
            types.push(RecordType::A);
        }
        if self.search_aaaa {
            types.push(RecordType::Aaaa);
        }
        if self.search_cname {
            types.push(RecordType::Cname);
        }
        if self.search_txt {
            types.push(RecordType::Txt);
        }
        if self.search_mx {
            types.push(RecordType::Mx);
        }
        if self.search_ns {
            types.push(RecordType::Ns);
        }
        if types.is_empty() {
            types.push(RecordType::A);
        }
        types
    }
}
