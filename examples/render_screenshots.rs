//! Renders authentic Ratatui TUI frames directly from `dnssearch::tui::ui::render`
//! into crisp vector SVG screenshots under `assets/screenshots/`.

use std::collections::VecDeque;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};

use dnssearch::dns::{MxRecord, RecordType};
use dnssearch::export::OutputFormat;
use dnssearch::scanner::{LogLevel, ScanResult, ScanStats};
use dnssearch::tui::app::{
    App, AppInit, ExportField, ExportModal, ModalState, RecordFilter, ScanStatus,
};
use dnssearch::tui::ui;
use dnssearch::wildcard::WildcardProfile;

fn build_showcase_app() -> App {
    let mut app = App::new(AppInit {
        domain: None,
        wordlist_path: PathBuf::from("names.txt"),
        resolvers: vec![
            "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
            "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
            "9.9.9.9:53".parse::<SocketAddr>().unwrap(),
        ],
        consumers: 64,
        timeout: Duration::from_secs(2),
        retries: 1,
        force_tld: false,
        rate_limit_qps: None,
        record_types: RecordType::ALL.to_vec(),
        check_wildcard: true,
        auto_export: None,
        demo_mode: false,
        demo_server: None,
    });

    app.modal = ModalState::None;
    app.domain = "acme-cloud.io".to_string();
    app.wordlist_label = "names.txt".to_string();
    app.status = ScanStatus::Scanning;
    app.spinner_tick = 3;

    let mut wc = WildcardProfile {
        detected: true,
        ..Default::default()
    };
    wc.a_ips.insert(Ipv4Addr::new(192, 0, 2, 254));
    app.wildcard = wc;

    app.stats = ScanStats {
        total: 129_407,
        completed: 87_996,
        hits: 14,
        wildcards_filtered: 24_812,
        nxdomains: 63_170,
        errors: 3,
        dns_queries: 527_976,
        avg_latency_ms: 14.6,
        current_qps: 1842.0,
        elapsed: Duration::from_secs(286),
        concurrency: 64,
    };
    app.peak_qps = 2190.0;
    app.qps_history = VecDeque::from(vec![
        320, 640, 980, 1210, 1450, 1520, 1680, 1740, 1610, 1790, 1920, 2050, 2110, 1980, 1890,
        1950, 2140, 2190, 2080, 1960, 1870, 1910, 2020, 1980, 1840, 1790, 1880, 1940, 2010, 1970,
        1860, 1820, 1910, 2040, 2120, 2090, 1980, 1890, 1850, 1930, 1990, 1920, 1842,
    ]);

    let now = Utc::now();
    app.results = vec![
        ScanResult {
            hostname: "api.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(104, 18, 22, 46), Ipv4Addr::new(104, 18, 23, 46)],
            aaaa: vec![Ipv6Addr::new(0x2606, 0x4700, 0x10, 0, 0, 0, 0x6812, 0x162e)],
            cname: Some("api-gateway.edge.acme-cdn.net".into()),
            txt: vec![
                "v=api3 env=production region=us-east-1".into(),
                "acme-verify=9f81c2e7b4a0".into(),
            ],
            mx: vec![],
            ns: vec![],
            latency_ms: 11,
            discovered_at: now,
        },
        ScanResult {
            hostname: "www.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(93, 184, 216, 34)],
            aaaa: vec![Ipv6Addr::new(0x2606, 0x2800, 0x220, 0x1, 0x248, 0x1893, 0x25c8, 0x1946)],
            cname: None,
            txt: vec!["google-site-verification=xK9pQ2".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 9,
            discovered_at: now,
        },
        ScanResult {
            hostname: "mail.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(198, 51, 100, 25)],
            aaaa: vec![],
            cname: None,
            txt: vec!["v=spf1 ip4:198.51.100.0/24 include:_spf.acme-cloud.io -all".into()],
            mx: vec![
                MxRecord { preference: 10, exchange: "mx1.acme-cloud.io".into() },
                MxRecord { preference: 20, exchange: "mx2.acme-cloud.io".into() },
            ],
            ns: vec![],
            latency_ms: 16,
            discovered_at: now,
        },
        ScanResult {
            hostname: "auth.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(104, 18, 99, 12)],
            aaaa: vec![],
            cname: Some("oidc-prod.us-east.edge.net".into()),
            txt: vec!["oidc-issuer=https://auth.acme-cloud.io".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 13,
            discovered_at: now,
        },
        ScanResult {
            hostname: "cdn.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(13, 224, 161, 14), Ipv4Addr::new(13, 224, 161, 88)],
            aaaa: vec![],
            cname: Some("d111111abcdef8.cloudfront.net".into()),
            txt: vec![],
            mx: vec![],
            ns: vec![],
            latency_ms: 8,
            discovered_at: now,
        },
        ScanResult {
            hostname: "staging.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(10, 42, 8, 15)],
            aaaa: vec![],
            cname: Some("elb-staging-01.internal".into()),
            txt: vec!["canary=true build=2026.11".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 24,
            discovered_at: now,
        },
        ScanResult {
            hostname: "vpn.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(203, 0, 113, 10)],
            aaaa: vec![],
            cname: None,
            txt: vec!["wireguard-gw-01".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 19,
            discovered_at: now,
        },
        ScanResult {
            hostname: "ns1.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(198, 51, 100, 53)],
            aaaa: vec![],
            cname: None,
            txt: vec![],
            mx: vec![],
            ns: vec!["ns1.acme-cloud.io".into()],
            latency_ms: 7,
            discovered_at: now,
        },
        ScanResult {
            hostname: "ns2.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(198, 51, 100, 54)],
            aaaa: vec![],
            cname: None,
            txt: vec![],
            mx: vec![],
            ns: vec!["ns2.acme-cloud.io".into()],
            latency_ms: 9,
            discovered_at: now,
        },
        ScanResult {
            hostname: "git.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(198, 51, 100, 22)],
            aaaa: vec![],
            cname: None,
            txt: vec!["ssh-ed25519 fingerprint=SHA256:4kP9".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 15,
            discovered_at: now,
        },
        ScanResult {
            hostname: "portal.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(198, 51, 100, 80)],
            aaaa: vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x80)],
            cname: None,
            txt: vec![],
            mx: vec![],
            ns: vec![],
            latency_ms: 48,
            discovered_at: now,
        },
        ScanResult {
            hostname: "metrics.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(10, 42, 99, 5)],
            aaaa: vec![],
            cname: None,
            txt: vec!["prometheus=v3".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 21,
            discovered_at: now,
        },
        ScanResult {
            hostname: "status.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(104, 16, 132, 229)],
            aaaa: vec![],
            cname: Some("stats.uptimerobot.com".into()),
            txt: vec![],
            mx: vec![],
            ns: vec![],
            latency_ms: 12,
            discovered_at: now,
        },
        ScanResult {
            hostname: "admin.acme-cloud.io".into(),
            a: vec![Ipv4Addr::new(203, 0, 113, 99)],
            aaaa: vec![Ipv6Addr::new(0x2001, 0xdb8, 0x85a3, 0, 0, 0, 0, 0x99)],
            cname: None,
            txt: vec![],
            mx: vec![],
            ns: vec![],
            latency_ms: 162,
            discovered_at: now,
        },
    ];

    app.logs.clear();
    app.push_log(
        LogLevel::Info,
        "Target: acme-cloud.io | 129407 candidates | Resolvers: 1.1.1.1:53, 8.8.8.8:53, 9.9.9.9:53",
    );
    app.push_log(
        LogLevel::Info,
        "Probing *.acme-cloud.io for wildcard DNS records...",
    );
    app.push_log(
        LogLevel::Warn,
        "Wildcard detected -> A=[192.0.2.254] (auto-filtering)",
    );
    app.push_log(LogLevel::Info, "Concurrency adjusted to 64 workers");
    app.push_log(
        LogLevel::Success,
        "Discovered 14 valid hosts (24,812 wildcard traps filtered)",
    );

    app.rebuild_filtered_indices();
    app.table_state.select(Some(0));
    app
}

fn color_to_hex(color: Color, default_hex: &str) -> String {
    match color {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::Black => "#0d1117".into(),
        Color::White => "#e6edf3".into(),
        Color::Cyan => "#38bdf8".into(),
        Color::Green => "#34d399".into(),
        Color::Yellow => "#fbbf24".into(),
        Color::Red => "#f87171".into(),
        Color::Magenta => "#c084fc".into(),
        Color::Blue => "#60a5fa".into(),
        Color::Gray => "#94a3b8".into(),
        Color::DarkGray => "#64748b".into(),
        _ => default_hex.into(),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn buffer_to_svg(buf: &Buffer, title: &str) -> String {
    let cols = buf.area.width as usize;
    let rows = buf.area.height as usize;

    let cell_w = 8.13_f64;
    let cell_h = 17.0_f64;
    let pad_x = 16.0_f64;
    let pad_top = 42.0_f64;
    let pad_bottom = 14.0_f64;

    let width = (cols as f64 * cell_w + pad_x * 2.0).ceil();
    let height = (rows as f64 * cell_h + pad_top + pad_bottom).ceil();

    let mut svg = String::with_capacity(64 * 1024);
    svg.push_str(&format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0} {height:.0}" width="{width:.0}" height="{height:.0}">
  <defs>
    <linearGradient id="winBorder" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.7"/>
      <stop offset="50%" stop-color="#34d399" stop-opacity="0.5"/>
      <stop offset="100%" stop-color="#c084fc" stop-opacity="0.7"/>
    </linearGradient>
  </defs>
  <rect x="1" y="1" width="{w2:.0}" height="{h2:.0}" rx="12" fill="#0d1117" stroke="url(#winBorder)" stroke-width="1.5"/>
  <rect x="2" y="2" width="{w4:.0}" height="32" rx="11" fill="#161b22"/>
  <rect x="2" y="22" width="{w4:.0}" height="12" fill="#161b22"/>
  <line x1="2" y1="34" x2="{w2:.0}" y2="34" stroke="#30363d" stroke-width="1"/>
  <circle cx="20" cy="18" r="5.5" fill="#f87171"/>
  <circle cx="38" cy="18" r="5.5" fill="#fbbf24"/>
  <circle cx="56" cy="18" r="5.5" fill="#34d399"/>
  <text x="{cx:.1}" y="22" text-anchor="middle" font-family="DejaVu Sans Mono, Liberation Mono, monospace" font-size="12" fill="#8b949e">{title}</text>
  <g font-family="DejaVu Sans Mono, Liberation Mono, monospace" font-size="13.5" xml:space="preserve">
"##,
        w2 = width - 2.0,
        h2 = height - 2.0,
        w4 = width - 4.0,
        cx = width / 2.0,
        title = xml_escape(title),
    ));

    // Pass 1: background cell fills (merged horizontally per row for compact SVG)
    for y in 0..rows {
        let py = pad_top + y as f64 * cell_h;
        let mut x = 0;
        while x < cols {
            let cell = &buf[(x as u16, y as u16)];
            let bg = color_to_hex(cell.bg, "#0d1117");
            let mut run = 1;
            while x + run < cols {
                let next = &buf[((x + run) as u16, y as u16)];
                if color_to_hex(next.bg, "#0d1117") == bg {
                    run += 1;
                } else {
                    break;
                }
            }
            if bg != "#0d1117" {
                let px = pad_x + x as f64 * cell_w;
                let rw = run as f64 * cell_w + 0.3;
                svg.push_str(&format!(
                    "    <rect x=\"{px:.1}\" y=\"{py:.1}\" width=\"{rw:.1}\" height=\"{ch:.1}\" fill=\"{bg}\"/>\n",
                    ch = cell_h + 0.3
                ));
            }
            x += run;
        }
    }

    // Pass 2: foreground text runs
    for y in 0..rows {
        let py = pad_top + y as f64 * cell_h + 13.0;
        let mut x = 0;
        while x < cols {
            let cell = &buf[(x as u16, y as u16)];
            let sym = cell.symbol();
            if sym == " " || sym.is_empty() {
                x += 1;
                continue;
            }
            let fg = color_to_hex(cell.fg, "#e6edf3");
            let bold = cell.modifier.contains(Modifier::BOLD);
            let px = pad_x + x as f64 * cell_w;

            // Merge consecutive non-empty cells with identical fg + bold
            let mut text = String::from(sym);
            let mut run = 1;
            while x + run < cols {
                let next = &buf[((x + run) as u16, y as u16)];
                let nsym = next.symbol();
                if color_to_hex(next.fg, "#e6edf3") == fg
                    && next.modifier.contains(Modifier::BOLD) == bold
                    && !nsym.is_empty()
                {
                    text.push_str(nsym);
                    run += 1;
                } else {
                    break;
                }
            }
            let trimmed = text.trim_end();
            if !trimmed.is_empty() {
                let weight = if bold { " font-weight=\"700\"" } else { "" };
                svg.push_str(&format!(
                    "    <text x=\"{px:.1}\" y=\"{py:.1}\" fill=\"{fg}\"{weight}>{}</text>\n",
                    xml_escape(trimmed)
                ));
            }
            x += run;
        }
    }

    svg.push_str("  </g>\n</svg>\n");
    svg
}

fn capture(app: &mut App, cols: u16, rows: u16, title: &str, out_path: &str) {
    let backend = TestBackend::new(cols, rows);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| ui::render(f, app))
        .expect("draw ratatui frame");
    let svg = buffer_to_svg(terminal.backend().buffer(), title);
    fs::write(out_path, svg).expect("write svg screenshot");
    println!("Wrote {out_path}");
}

fn main() {
    fs::create_dir_all("assets/screenshots").expect("create screenshots dir");

    // 1. Main live scanning dashboard
    let mut app = build_showcase_app();
    capture(
        &mut app,
        132,
        38,
        "dnssearch -d acme-cloud.io -c 64 --all  —  Live Scanning Dashboard",
        "assets/screenshots/tui-dashboard.svg",
    );

    // 2. Filtered & inspected view (TXT tab + active search + Mail inspector)
    let mut filtered_app = build_showcase_app();
    filtered_app.record_filter = RecordFilter::Only(RecordType::Txt);
    filtered_app.rebuild_filtered_indices();
    filtered_app.table_state.select(Some(2)); // mail.acme-cloud.io
    filtered_app.status = ScanStatus::Completed;
    filtered_app.stats.completed = filtered_app.stats.total;
    capture(
        &mut filtered_app,
        132,
        38,
        "dnssearch — Filtered View (TXT Records) & Record Inspector",
        "assets/screenshots/tui-filtered-inspector.svg",
    );

    // 3. Export modal overlay
    let mut export_app = build_showcase_app();
    export_app.modal = ModalState::Export(ExportModal {
        format: OutputFormat::Json,
        path: "dnssearch-acme-cloud_io.json".into(),
        active_field: ExportField::Format,
    });
    capture(
        &mut export_app,
        132,
        38,
        "dnssearch — Export Results Modal (JSON / CSV / TXT)",
        "assets/screenshots/tui-export-modal.svg",
    );

    // 4. New Scan / Target configuration modal
    let mut new_scan_app = build_showcase_app();
    new_scan_app.open_new_scan_modal();
    capture(
        &mut new_scan_app,
        132,
        38,
        "dnssearch — New Scan & Target Configuration Modal",
        "assets/screenshots/tui-new-scan-modal.svg",
    );
}
