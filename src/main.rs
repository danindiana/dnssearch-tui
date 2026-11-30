//! dnssearch — Fast async subdomain enumeration tool with an interactive Ratatui TUI.

mod cli;
mod dns;
mod domain;
mod export;
mod scanner;
mod tui;
mod wildcard;
mod wordlist;

use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::cli::Cli;
use crate::dns::{DnsClient, MockDnsServer, parse_resolv_conf, parse_resolvers};
use crate::domain::normalize_domain;
use crate::export::{OutputFormat, export_results};
use crate::scanner::{ScanConfig, ScanEvent, spawn_scan};
use crate::tui::{App, AppInit, run_tui};
use crate::wordlist::{builtin_wordlist, load_wordlist};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let record_types = cli.enabled_record_types();
    let timeout = Duration::from_millis(cli.timeout_ms.max(100));

    // Resolve target domain (and optional local demo server)
    let (domain, resolvers, demo_server) = if cli.demo {
        let demo_domain = cli
            .domain
            .as_deref()
            .map(|d| normalize_domain(d, cli.force_tld))
            .transpose()
            .map_err(anyhow::Error::msg)?
            .unwrap_or_else(|| "demo.local".to_string());
        let server = MockDnsServer::start_demo(&demo_domain)
            .await
            .context("failed to start local demo DNS server")?;
        let addr = server.addr;
        (Some(demo_domain), vec![addr], Some(server))
    } else {
        let domain = cli
            .domain
            .as_deref()
            .map(|d| normalize_domain(d, cli.force_tld))
            .transpose()
            .map_err(anyhow::Error::msg)?;
        let resolvers = match cli.resolvers.as_deref() {
            Some(spec) => {
                let parsed = parse_resolvers(spec);
                if parsed.is_empty() {
                    bail!("no valid DNS resolver addresses found in '{spec}'");
                }
                parsed
            }
            None => parse_resolv_conf(),
        };
        (domain, resolvers, None)
    };

    let auto_export = cli.output.clone().map(|path| {
        let fmt = cli
            .format
            .or_else(|| OutputFormat::infer_from_path(&path))
            .unwrap_or(OutputFormat::Json);
        (path, fmt)
    });

    let use_tui = !cli.no_tui && std::io::stdout().is_terminal() && std::io::stdin().is_terminal();

    if use_tui {
        let app = App::new(AppInit {
            domain,
            wordlist_path: cli.wordlist,
            resolvers,
            consumers: cli.consumers.max(1),
            timeout,
            retries: cli.retries,
            force_tld: cli.force_tld,
            rate_limit_qps: cli.rate_limit,
            record_types,
            check_wildcard: !cli.no_wildcard,
            auto_export,
            demo_mode: cli.demo,
            demo_server,
        });
        run_tui(app)?;
    } else {
        let Some(domain) = domain else {
            bail!("--domain is required in non-interactive (--no-tui / piped) mode");
        };
        run_plain(
            &cli,
            domain,
            resolvers,
            record_types,
            timeout,
            auto_export,
            demo_server,
        )
        .await?;
    }

    Ok(())
}

async fn run_plain(
    cli: &Cli,
    domain: String,
    resolvers: Vec<std::net::SocketAddr>,
    record_types: Vec<dns::RecordType>,
    timeout: Duration,
    auto_export: Option<(std::path::PathBuf, OutputFormat)>,
    _demo_server: Option<MockDnsServer>,
) -> Result<()> {
    let loaded = if cli.demo {
        builtin_wordlist()
    } else {
        match load_wordlist(&cli.wordlist) {
            Ok(wl) => wl,
            Err(e) => {
                eprintln!("[warn] {e} — using built-in wordlist");
                builtin_wordlist()
            }
        }
    };

    eprintln!(
        "dnssearch v{} | target={} | wordlist={} ({} entries) | workers={}",
        env!("CARGO_PKG_VERSION"),
        domain,
        loaded.source_label,
        loaded.entries.len(),
        cli.consumers.max(1)
    );

    let client = DnsClient::new(resolvers, timeout, cli.retries)?;
    let cfg = ScanConfig {
        domain,
        wordlist: loaded.entries,
        record_types,
        consumers: cli.consumers.max(1),
        check_wildcard: !cli.no_wildcard,
        rate_limit_qps: cli.rate_limit,
    };

    let (control, mut rx) = spawn_scan(client, cfg);

    // Graceful Ctrl+C handler
    let ctrl_sig = control.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\n[!] Interrupting scan...");
            ctrl_sig.cancel();
        }
    });

    let mut results = Vec::new();
    let mut final_stats = None;

    while let Some(ev) = rx.recv().await {
        match ev {
            ScanEvent::WildcardDetected(profile) => {
                if profile.detected {
                    eprintln!("[!] Detected Wildcard: {}", profile.summary());
                }
            }
            ScanEvent::Result(res) => {
                println!("{}", res.format_plain_line());
                results.push(res);
            }
            ScanEvent::Finished(stats) => {
                final_stats = Some(stats);
                break;
            }
            _ => {}
        }
    }

    if let Some((path, fmt)) = auto_export {
        export_results(&path, fmt, &results)?;
        eprintln!(
            "[+] Exported {} results ({}) -> {}",
            results.len(),
            fmt.label(),
            path.display()
        );
    }

    if let Some(stats) = final_stats {
        eprintln!(
            "\nDONE | tested={}/{} | hits={} | wildcards_filtered={} | errors={} | time={:.2}s | qps={:.1}",
            stats.completed,
            stats.total,
            stats.hits,
            stats.wildcards_filtered,
            stats.errors,
            stats.elapsed.as_secs_f64(),
            stats.current_qps
        );
    }

    Ok(())
}
