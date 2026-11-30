//! Ratatui rendering logic for the dnssearch dashboard, inspector, sparkline, and popups.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Gauge, Paragraph, Row, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Sparkline, Table, Tabs, Wrap,
};

use crate::dns::RecordType;
use crate::export::OutputFormat;
use crate::scanner::LogLevel;
use crate::tui::app::{
    App, ConfigField, ExportField, ExportModal, FocusPane, ModalState, NewScanModal, RecordFilter,
    ScanStatus,
};
use crate::tui::theme;

pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(theme::BG_BASE)), area);

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header bar
            Constraint::Length(5), // Telemetry row (Progress | Sparkline | Stats)
            Constraint::Length(3), // Record Tabs + Live Filter
            Constraint::Min(8),    // Main workspace (Results Table | Inspector + Logs)
            Constraint::Length(1), // Footer keybinds / toast
        ])
        .split(area);

    render_header(frame, app, root[0]);
    render_telemetry(frame, app, root[1]);
    render_filter_bar(frame, app, root[2]);
    render_workspace(frame, app, root[3]);
    render_footer(frame, app, root[4]);

    match app.modal.clone() {
        ModalState::None => {}
        ModalState::Help => render_help_modal(frame, area),
        ModalState::Export(m) => render_export_modal(frame, area, &m, app.results.len()),
        ModalState::NewScan(m) => render_new_scan_modal(frame, area, &m),
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_PANEL));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(30), Constraint::Length(38)])
        .split(inner);

    let target = if app.domain.is_empty() {
        "(no target)".to_string()
    } else {
        app.domain.clone()
    };

    let demo_badge = if app.demo_mode {
        Span::styled(
            " DEMO ",
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_VIOLET)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let left = Line::from(vec![
        Span::styled(
            " ◈ DNSSEARCH ",
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(theme::TEXT_MUTED),
        ),
        demo_badge,
        Span::styled("  Target: ", Style::default().fg(theme::TEXT_SECONDARY)),
        Span::styled(
            target,
            Style::default()
                .fg(theme::TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("   Resolvers: {}", app.resolvers.len()),
            Style::default().fg(theme::TEXT_MUTED),
        ),
    ]);
    frame.render_widget(Paragraph::new(left), cols[0]);

    let wildcard_span = if !app.check_wildcard {
        Span::styled(" ○ WC OFF ", Style::default().fg(theme::TEXT_MUTED))
    } else if app.wildcard.detected {
        Span::styled(
            " ⚠ WILDCARD ",
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_AMBER)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " ✓ NO WILDCARD ",
            Style::default().fg(theme::ACCENT_EMERALD),
        )
    };

    let spinner = theme::SPINNER_FRAMES[app.spinner_tick % theme::SPINNER_FRAMES.len()];
    let status_span = match app.status {
        ScanStatus::Idle => Span::styled(
            " ● IDLE ",
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::TEXT_SECONDARY)
                .add_modifier(Modifier::BOLD),
        ),
        ScanStatus::Scanning => Span::styled(
            format!(" {spinner} SCANNING "),
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        ScanStatus::Paused => Span::styled(
            " ⏸ PAUSED ",
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        ScanStatus::Completed => Span::styled(
            " ✓ COMPLETE ",
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
    };

    let right = Line::from(vec![wildcard_span, Span::raw(" "), status_span, Span::raw(" ")]);
    frame.render_widget(Paragraph::new(right).alignment(Alignment::Right), cols[1]);
}

fn render_telemetry(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(area);

    // 1. Progress & ETA panel
    let prog_block = Block::default()
        .title(Span::styled(" Progress ", theme::title_style(false)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_PANEL));
    let prog_inner = prog_block.inner(cols[0]);
    frame.render_widget(prog_block, cols[0]);

    let prog_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1), Constraint::Min(0)])
        .split(prog_inner);

    let ratio = app.stats.progress_ratio();
    let pct = ratio * 100.0;
    let gauge_color = match app.status {
        ScanStatus::Completed => theme::ACCENT_EMERALD,
        ScanStatus::Paused => theme::ACCENT_AMBER,
        _ => theme::ACCENT_CYAN,
    };
    let gauge = Gauge::default()
        .gauge_style(
            Style::default()
                .fg(gauge_color)
                .bg(theme::BG_BASE)
                .add_modifier(Modifier::BOLD),
        )
        .ratio(ratio)
        .label(format!(
            "{}/{} ({pct:.1}%)",
            app.stats.completed, app.stats.total
        ));
    frame.render_widget(gauge, prog_rows[0]);

    let eta_text = app
        .stats
        .eta()
        .map(format_duration)
        .unwrap_or_else(|| "--".to_string());
    let prog_meta = Line::from(vec![
        Span::styled("Elapsed ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format_duration(app.stats.elapsed),
            Style::default().fg(theme::TEXT_PRIMARY),
        ),
        Span::styled("  ETA ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(eta_text, Style::default().fg(theme::ACCENT_CYAN)),
        Span::styled("  Workers ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", app.stats.concurrency),
            Style::default()
                .fg(theme::ACCENT_AMBER)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(prog_meta), prog_rows[2]);

    // 2. Throughput Sparkline panel
    let spark_block = Block::default()
        .title(Span::styled(" Throughput (QPS) ", theme::title_style(false)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_PANEL));
    let spark_inner = spark_block.inner(cols[1]);
    frame.render_widget(spark_block, cols[1]);

    let spark_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(1)])
        .split(spark_inner);

    let spark_data: Vec<u64> = app.qps_history.iter().copied().collect();
    let sparkline = Sparkline::default()
        .data(&spark_data)
        .style(Style::default().fg(theme::ACCENT_CYAN).bg(theme::BG_PANEL));
    frame.render_widget(sparkline, spark_rows[0]);

    let qps_meta = Line::from(vec![
        Span::styled("Now ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{:.0}/s", app.stats.current_qps),
            Style::default()
                .fg(theme::ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  Peak ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{:.0}/s", app.peak_qps),
            Style::default().fg(theme::TEXT_PRIMARY),
        ),
        Span::styled("  Avg ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{:.1}ms", app.stats.avg_latency_ms),
            Style::default().fg(theme::ACCENT_VIOLET),
        ),
    ]);
    frame.render_widget(Paragraph::new(qps_meta), spark_rows[1]);

    // 3. Discovery Summary panel
    let sum_block = Block::default()
        .title(Span::styled(" Telemetry ", theme::title_style(false)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_PANEL));
    let sum_inner = sum_block.inner(cols[2]);
    frame.render_widget(sum_block, cols[2]);

    let line1 = Line::from(vec![
        Span::styled("Hits ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", app.results.len()),
            Style::default()
                .fg(theme::ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("   WC Filtered ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", app.stats.wildcards_filtered),
            Style::default().fg(theme::ACCENT_AMBER),
        ),
        Span::styled("   Err ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", app.stats.errors),
            Style::default().fg(if app.stats.errors > 0 {
                theme::ACCENT_RED
            } else {
                theme::TEXT_MUTED
            }),
        ),
    ]);

    let line2 = Line::from(vec![
        Span::styled("Queries ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", app.stats.dns_queries),
            Style::default().fg(theme::TEXT_SECONDARY),
        ),
        Span::styled("   NX ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", app.stats.nxdomains),
            Style::default().fg(theme::TEXT_MUTED),
        ),
    ]);

    let mut rec_spans = Vec::new();
    for rt in RecordType::ALL {
        let count = app.record_type_count(RecordFilter::Only(rt));
        let col = theme::record_color(rt.as_str());
        rec_spans.push(Span::styled(
            format!("{}:", rt.as_str()),
            Style::default().fg(col).add_modifier(Modifier::BOLD),
        ));
        rec_spans.push(Span::styled(
            format!("{count} "),
            Style::default().fg(if count > 0 {
                theme::TEXT_PRIMARY
            } else {
                theme::TEXT_MUTED
            }),
        ));
    }

    let summary_lines = vec![line1, line2, Line::from(rec_spans)];
    frame.render_widget(Paragraph::new(summary_lines), sum_inner);
}

fn render_filter_bar(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Length(42)])
        .split(area);

    let tab_titles: Vec<Line> = RecordFilter::TABS
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let count = app.record_type_count(*f);
            let num = i + 1;
            let color = match f {
                RecordFilter::All => theme::ACCENT_CYAN,
                RecordFilter::Only(rt) => theme::record_color(rt.as_str()),
            };
            Line::from(vec![
                Span::styled(format!("[{num}]"), Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    format!("{} ", f.label()),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("({count})"), Style::default().fg(theme::TEXT_SECONDARY)),
            ])
        })
        .collect();

    let tabs = Tabs::new(tab_titles)
        .select(app.record_filter.index())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(theme::BORDER_DIM))
                .style(Style::default().bg(theme::BG_PANEL)),
        )
        .highlight_style(
            Style::default()
                .bg(theme::BG_HIGHLIGHT)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled("│", Style::default().fg(theme::BORDER_DIM)));
    frame.render_widget(tabs, cols[0]);

    let search_border = if app.search_active {
        theme::BORDER_FOCUS
    } else {
        theme::BORDER_DIM
    };
    let search_content = if app.search_active {
        Line::from(vec![
            Span::styled(" / ", Style::default().fg(theme::ACCENT_CYAN).add_modifier(Modifier::BOLD)),
            Span::styled(&app.search_query, Style::default().fg(theme::TEXT_PRIMARY)),
            Span::styled("█", Style::default().fg(theme::ACCENT_CYAN)),
        ])
    } else if !app.search_query.is_empty() {
        Line::from(vec![
            Span::styled(" / ", Style::default().fg(theme::ACCENT_AMBER)),
            Span::styled(&app.search_query, Style::default().fg(theme::TEXT_PRIMARY)),
            Span::styled(
                format!(" ({} shown)  Sort: {}", app.filtered_indices.len(), app.sort_order.label()),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(" [/] Filter hosts...  ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled("Sort: ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                app.sort_order.label(),
                Style::default().fg(theme::ACCENT_CYAN),
            ),
        ])
    };

    let search_box = Paragraph::new(search_content).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(search_border))
            .style(Style::default().bg(theme::BG_PANEL)),
    );
    frame.render_widget(search_box, cols[1]);
}

fn render_workspace(frame: &mut Frame, app: &mut App, area: Rect) {
    if area.width < 90 {
        render_results_table(frame, app, area);
        return;
    }

    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(area);

    render_results_table(frame, app, split[0]);

    let right_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(split[1]);

    render_inspector(frame, app, right_split[0]);
    render_logs(frame, app, right_split[1]);
}

fn render_results_table(frame: &mut Frame, app: &mut App, area: Rect) {
    let focused = app.focus == FocusPane::Results;
    let title = format!(
        " Discovered Subdomains ({}/{}) ",
        app.filtered_indices.len(),
        app.results.len()
    );

    let block = Block::default()
        .title(Span::styled(title, theme::title_style(focused)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme::block_border_style(focused))
        .style(Style::default().bg(theme::BG_PANEL));

    let header = Row::new(vec![
        Cell::from("#").style(Style::default().fg(theme::TEXT_MUTED)),
        Cell::from("Hostname").style(
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Cell::from("Records").style(
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Cell::from("Primary Answer").style(
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Cell::from("RTT").style(
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    ])
    .height(1)
    .style(Style::default().bg(theme::BG_BASE));

    let rows: Vec<Row> = app
        .filtered_indices
        .iter()
        .enumerate()
        .map(|(row_idx, &orig_idx)| {
            let r = &app.results[orig_idx];
            let badges: Vec<Span> = r
                .record_badges()
                .into_iter()
                .flat_map(|b| {
                    vec![
                        Span::styled(
                            b,
                            Style::default()
                                .fg(theme::record_color(b))
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(" "),
                    ]
                })
                .collect();

            let latency_color = if r.latency_ms < 40 {
                theme::ACCENT_EMERALD
            } else if r.latency_ms < 150 {
                theme::ACCENT_AMBER
            } else {
                theme::ACCENT_RED
            };

            Row::new(vec![
                Cell::from(format!("{}", row_idx + 1))
                    .style(Style::default().fg(theme::TEXT_MUTED)),
                Cell::from(r.hostname.clone()).style(
                    Style::default()
                        .fg(theme::TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
                Cell::from(Line::from(badges)),
                Cell::from(r.primary_address())
                    .style(Style::default().fg(theme::TEXT_SECONDARY)),
                Cell::from(format!("{}ms", r.latency_ms))
                    .style(Style::default().fg(latency_color)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Percentage(34),
            Constraint::Length(18),
            Constraint::Percentage(34),
            Constraint::Length(7),
        ],
    )
    .header(header)
    .block(block)
    .row_highlight_style(
        Style::default()
            .bg(theme::BG_HIGHLIGHT)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut app.table_state);

    // Render scrollbar along right edge
    if app.filtered_indices.len() > 1 {
        let mut sb_state = ScrollbarState::new(app.filtered_indices.len())
            .position(app.table_state.selected().unwrap_or(0));
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(theme::ACCENT_CYAN))
            .track_style(Style::default().fg(theme::BORDER_DIM));
        let inner = Rect {
            x: area.x,
            y: area.y + 1,
            width: area.width,
            height: area.height.saturating_sub(2),
        };
        frame.render_stateful_widget(scrollbar, inner, &mut sb_state);
    }
}

fn render_inspector(frame: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == FocusPane::Inspector;
    let block = Block::default()
        .title(Span::styled(" Record Inspector ", theme::title_style(focused)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme::block_border_style(focused))
        .style(Style::default().bg(theme::BG_PANEL));

    let lines = if let Some(r) = app.selected_result() {
        let mut out = vec![
            Line::from(vec![
                Span::styled("Host: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    &r.hostname,
                    Style::default()
                        .fg(theme::ACCENT_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("RTT:  ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    format!("{}ms", r.latency_ms),
                    Style::default().fg(theme::ACCENT_EMERALD),
                ),
                Span::styled("   Found: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    r.discovered_at.format("%H:%M:%S UTC").to_string(),
                    Style::default().fg(theme::TEXT_SECONDARY),
                ),
            ]),
            Line::from(""),
        ];

        if !r.a.is_empty() {
            out.push(section_header("A (IPv4)", theme::ACCENT_EMERALD));
            for ip in &r.a {
                out.push(Line::from(vec![
                    Span::styled("  • ", Style::default().fg(theme::ACCENT_EMERALD)),
                    Span::styled(ip.to_string(), Style::default().fg(theme::TEXT_PRIMARY)),
                ]));
            }
        }
        if !r.aaaa.is_empty() {
            out.push(section_header("AAAA (IPv6)", theme::ACCENT_TEAL));
            for ip in &r.aaaa {
                out.push(Line::from(vec![
                    Span::styled("  • ", Style::default().fg(theme::ACCENT_TEAL)),
                    Span::styled(ip.to_string(), Style::default().fg(theme::TEXT_PRIMARY)),
                ]));
            }
        }
        if let Some(ref cname) = r.cname {
            out.push(section_header("CNAME", theme::ACCENT_VIOLET));
            out.push(Line::from(vec![
                Span::styled("  → ", Style::default().fg(theme::ACCENT_VIOLET)),
                Span::styled(cname, Style::default().fg(theme::TEXT_PRIMARY)),
            ]));
        }
        if !r.txt.is_empty() {
            out.push(section_header("TXT", theme::ACCENT_AMBER));
            for t in &r.txt {
                out.push(Line::from(vec![
                    Span::styled("  \" ", Style::default().fg(theme::ACCENT_AMBER)),
                    Span::styled(t, Style::default().fg(theme::TEXT_PRIMARY)),
                ]));
            }
        }
        if !r.mx.is_empty() {
            out.push(section_header("MX", theme::ACCENT_BLUE));
            for mx in &r.mx {
                out.push(Line::from(vec![
                    Span::styled(
                        format!("  [{}] ", mx.preference),
                        Style::default().fg(theme::ACCENT_BLUE),
                    ),
                    Span::styled(&mx.exchange, Style::default().fg(theme::TEXT_PRIMARY)),
                ]));
            }
        }
        if !r.ns.is_empty() {
            out.push(section_header("NS", theme::ACCENT_ORANGE));
            for ns in &r.ns {
                out.push(Line::from(vec![
                    Span::styled("  • ", Style::default().fg(theme::ACCENT_ORANGE)),
                    Span::styled(ns, Style::default().fg(theme::TEXT_PRIMARY)),
                ]));
            }
        }
        out
    } else {
        vec![
            Line::from(""),
            Line::from(Span::styled(
                "  Select a discovered subdomain to inspect its DNS records.",
                Style::default().fg(theme::TEXT_MUTED),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Wordlist: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(&app.wordlist_label, Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
            Line::from(vec![
                Span::styled("  Wildcard: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    app.wildcard.summary(),
                    Style::default().fg(if app.wildcard.detected {
                        theme::ACCENT_AMBER
                    } else {
                        theme::ACCENT_EMERALD
                    }),
                ),
            ]),
        ]
    };

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((app.inspector_scroll, 0));
    frame.render_widget(paragraph, area);
}

fn section_header(label: &str, color: Color) -> Line<'static> {
    Line::from(Span::styled(
        format!("▸ {label}"),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    ))
}

fn render_logs(frame: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == FocusPane::Logs;
    let block = Block::default()
        .title(Span::styled(" Activity Log ", theme::title_style(focused)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme::block_border_style(focused))
        .style(Style::default().bg(theme::BG_PANEL));

    let inner_height = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line> = app
        .logs
        .iter()
        .map(|entry| {
            let (icon, color) = match entry.level {
                LogLevel::Info => ("ℹ", theme::ACCENT_CYAN),
                LogLevel::Success => ("✓", theme::ACCENT_EMERALD),
                LogLevel::Warn => ("⚠", theme::ACCENT_AMBER),
                LogLevel::Error => ("✖", theme::ACCENT_RED),
            };
            Line::from(vec![
                Span::styled(
                    format!("{} ", entry.timestamp.format("%H:%M:%S")),
                    Style::default().fg(theme::TEXT_MUTED),
                ),
                Span::styled(format!("{icon} "), Style::default().fg(color)),
                Span::styled(&entry.message, Style::default().fg(theme::TEXT_SECONDARY)),
            ])
        })
        .collect();

    let auto_scroll = lines.len().saturating_sub(inner_height) as u16;
    let scroll = if focused {
        app.log_scroll.min(auto_scroll)
    } else {
        auto_scroll
    };

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: true })
        .scroll((scroll, 0));
    frame.render_widget(paragraph, area);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    if let Some(ref toast) = app.toast {
        let color = match toast.level {
            LogLevel::Info => theme::ACCENT_CYAN,
            LogLevel::Success => theme::ACCENT_EMERALD,
            LogLevel::Warn => theme::ACCENT_AMBER,
            LogLevel::Error => theme::ACCENT_RED,
        };
        let line = Line::from(vec![
            Span::styled(
                " ● ",
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                &toast.message,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let hints = [
        ("Space", "Pause"),
        ("+/-", "Workers"),
        ("/", "Filter"),
        ("s", "Sort"),
        ("1-7", "Type"),
        ("Tab", "Focus"),
        ("e", "Export"),
        ("n", "New Scan"),
        ("?", "Help"),
        ("q", "Quit"),
    ];

    let mut spans = vec![Span::raw(" ")];
    for (k, desc) in hints {
        spans.push(Span::styled(format!(" {k} "), theme::keycap_style()));
        spans.push(Span::styled(format!(" {desc}  "), theme::label_style()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_help_modal(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(62, 65, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(" Keyboard Shortcuts ", theme::title_style(true)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_FOCUS))
        .style(Style::default().bg(theme::BG_MODAL));

    let rows = [
        ("↑ / ↓ or j / k", "Move selection / scroll focused pane"),
        ("PgUp / PgDn", "Jump 15 rows up or down"),
        ("g / G", "Jump to first / last discovered host"),
        ("Tab", "Cycle focus (Results → Inspector → Logs)"),
        ("1 – 7", "Filter by record type (All, A, AAAA, CNAME, TXT, MX, NS)"),
        ("/", "Incremental live search across hosts, IPs, CNAME, TXT"),
        ("s", "Cycle sort order (Discovery, Host A→Z, Latency, Target)"),
        ("Space or p", "Pause / resume active scan"),
        ("+ / -", "Dynamically increase / decrease concurrent workers"),
        ("e", "Open Export modal (JSON / CSV / TXT)"),
        ("n", "Open New Scan / Target configuration modal"),
        ("q / Ctrl+C", "Gracefully cancel scan and exit"),
    ];

    let mut lines = vec![Line::from("")];
    for (k, d) in rows {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {k:<16}"),
                Style::default()
                    .fg(theme::ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(d, Style::default().fg(theme::TEXT_PRIMARY)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Press Esc, Enter, or ? to close.",
        Style::default().fg(theme::TEXT_MUTED),
    )));

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_export_modal(frame: &mut Frame, area: Rect, modal: &ExportModal, count: usize) {
    let popup = centered_rect(58, 38, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            format!(" Export Results ({count} hosts) "),
            theme::title_style(true),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_FOCUS))
        .style(Style::default().bg(theme::BG_MODAL));

    let mut fmt_spans = vec![Span::styled(
        "  Format:   ",
        Style::default().fg(if modal.active_field == ExportField::Format {
            theme::ACCENT_CYAN
        } else {
            theme::TEXT_SECONDARY
        }),
    )];
    for fmt in OutputFormat::ALL {
        let selected = fmt == modal.format;
        fmt_spans.push(Span::styled(
            format!(" {} ", fmt.label()),
            if selected {
                Style::default()
                    .fg(theme::BG_BASE)
                    .bg(theme::ACCENT_EMERALD)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme::TEXT_MUTED)
            },
        ));
        fmt_spans.push(Span::raw("  "));
    }

    let path_cursor = if modal.active_field == ExportField::Path {
        "█"
    } else {
        ""
    };
    let lines = vec![
        Line::from(""),
        Line::from(fmt_spans),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  Filename: ",
                Style::default().fg(if modal.active_field == ExportField::Path {
                    theme::ACCENT_CYAN
                } else {
                    theme::TEXT_SECONDARY
                }),
            ),
            Span::styled(
                &modal.path,
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(path_cursor, Style::default().fg(theme::ACCENT_CYAN)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "  [Tab/↑↓] Switch field   [←/→] Format   [Enter] Save   [Esc] Cancel",
            Style::default().fg(theme::TEXT_MUTED),
        )),
    ];

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_new_scan_modal(frame: &mut Frame, area: Rect, modal: &NewScanModal) {
    let popup = centered_rect(64, 54, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            " Configure & Start Scan ",
            theme::title_style(true),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_FOCUS))
        .style(Style::default().bg(theme::BG_MODAL));

    let field_label = |f: ConfigField, text: &'static str| {
        Span::styled(
            text,
            Style::default()
                .fg(if modal.active_field == f {
                    theme::ACCENT_CYAN
                } else {
                    theme::TEXT_SECONDARY
                })
                .add_modifier(if modal.active_field == f {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        )
    };
    let cursor = |f: ConfigField| {
        if modal.active_field == f {
            Span::styled("█", Style::default().fg(theme::ACCENT_CYAN))
        } else {
            Span::raw("")
        }
    };

    let mut rec_spans = vec![field_label(ConfigField::Records, "  Records:   ")];
    for (i, rt) in RecordType::ALL.iter().enumerate() {
        let on = modal.records[i];
        let focused = modal.active_field == ConfigField::Records && modal.record_cursor == i;
        let style = if focused {
            Style::default()
                .fg(theme::BG_BASE)
                .bg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD)
        } else if on {
            Style::default()
                .fg(theme::record_color(rt.as_str()))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::TEXT_MUTED)
        };
        let mark = if on { "✓" } else { "·" };
        rec_spans.push(Span::styled(format!(" [{mark} {}] ", rt.as_str()), style));
    }

    let mut lines = vec![
        Line::from(""),
        Line::from(vec![
            field_label(ConfigField::Domain, "  Domain:    "),
            Span::styled(
                &modal.domain,
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
            cursor(ConfigField::Domain),
        ]),
        Line::from(""),
        Line::from(vec![
            field_label(ConfigField::Wordlist, "  Wordlist:  "),
            Span::styled(&modal.wordlist, Style::default().fg(theme::TEXT_PRIMARY)),
            cursor(ConfigField::Wordlist),
        ]),
        Line::from(""),
        Line::from(vec![
            field_label(ConfigField::Consumers, "  Workers:   "),
            Span::styled(&modal.consumers, Style::default().fg(theme::ACCENT_AMBER)),
            cursor(ConfigField::Consumers),
        ]),
        Line::from(""),
        Line::from(rec_spans),
        Line::from(""),
        Line::from(vec![
            field_label(ConfigField::Wildcard, "  Wildcard:  "),
            Span::styled(
                if modal.check_wildcard {
                    "[✓] Auto-detect & filter wildcard DNS"
                } else {
                    "[ ] Disabled"
                },
                Style::default().fg(if modal.check_wildcard {
                    theme::ACCENT_EMERALD
                } else {
                    theme::TEXT_MUTED
                }),
            ),
        ]),
    ];

    if let Some(ref err) = modal.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("  ✖ {err}"),
            Style::default()
                .fg(theme::ACCENT_RED)
                .add_modifier(Modifier::BOLD),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  [Tab/↑↓] Field   [←/→ + Space] Toggle   [Enter] Start Scan   [Esc] Close",
        Style::default().fg(theme::TEXT_MUTED),
    )));

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: false }),
        popup,
    );
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn format_duration(d: std::time::Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("{:.1}s", d.as_secs_f64())
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::ScanResult;
    use crate::tui::app::AppInit;
    use chrono::Utc;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::time::Duration;

    fn sample_app() -> App {
        let mut app = App::new(AppInit {
            domain: None,
            wordlist_path: PathBuf::from("names.txt"),
            resolvers: vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()],
            consumers: 32,
            timeout: Duration::from_secs(2),
            retries: 1,
            force_tld: false,
            rate_limit_qps: None,
            record_types: RecordType::ALL.to_vec(),
            check_wildcard: true,
            auto_export: None,
            demo_mode: true,
            demo_server: None,
        });
        app.modal = ModalState::None;
        app.domain = "example.com".into();
        app.results.push(ScanResult {
            hostname: "api.example.com".into(),
            a: vec![Ipv4Addr::new(104, 18, 22, 46)],
            aaaa: vec![],
            cname: Some("edge.example.net".into()),
            txt: vec!["v=spf1 ~all".into()],
            mx: vec![],
            ns: vec![],
            latency_ms: 14,
            discovered_at: Utc::now(),
        });
        app.rebuild_filtered_indices();
        app
    }

    #[test]
    fn renders_dashboard_and_modals_cleanly() {
        let backend = TestBackend::new(120, 36);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = sample_app();

        // Main dashboard
        terminal.draw(|f| render(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer().clone();
        let text: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("DNSSEARCH"));
        assert!(text.contains("api.example.com"));

        // Help modal
        app.modal = ModalState::Help;
        terminal.draw(|f| render(f, &mut app)).unwrap();

        // Export modal
        app.modal = ModalState::Export(ExportModal {
            format: OutputFormat::Json,
            path: "out.json".into(),
            active_field: ExportField::Format,
        });
        terminal.draw(|f| render(f, &mut app)).unwrap();

        // New scan modal
        app.open_new_scan_modal();
        terminal.draw(|f| render(f, &mut app)).unwrap();

        // Narrow terminal fallback
        let narrow = TestBackend::new(72, 24);
        let mut narrow_term = Terminal::new(narrow).unwrap();
        app.modal = ModalState::None;
        narrow_term.draw(|f| render(f, &mut app)).unwrap();
    }
}
