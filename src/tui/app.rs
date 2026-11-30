//! TUI application state, input handling, filtering, sorting, and live scan management.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::widgets::TableState;
use tokio::sync::mpsc;

use crate::dns::{DnsClient, MockDnsServer, RecordType};
use crate::domain::normalize_domain;
use crate::export::{OutputFormat, export_results};
use crate::scanner::{
    LogEntry, LogLevel, ScanConfig, ScanControl, ScanEvent, ScanResult, ScanStats, spawn_scan,
};
use crate::wildcard::WildcardProfile;
use crate::wordlist::{builtin_wordlist, load_wordlist_with_fallback};

const SPARKLINE_CAPACITY: usize = 64;
const MAX_LOG_ENTRIES: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    Idle,
    Scanning,
    Paused,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordFilter {
    All,
    Only(RecordType),
}

impl RecordFilter {
    pub const TABS: [Self; 7] = [
        Self::All,
        Self::Only(RecordType::A),
        Self::Only(RecordType::Aaaa),
        Self::Only(RecordType::Cname),
        Self::Only(RecordType::Txt),
        Self::Only(RecordType::Mx),
        Self::Only(RecordType::Ns),
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Only(rt) => rt.as_str(),
        }
    }

    pub fn index(self) -> usize {
        Self::TABS.iter().position(|t| *t == self).unwrap_or(0)
    }

    pub fn matches(self, r: &ScanResult) -> bool {
        match self {
            Self::All => true,
            Self::Only(rt) => r.has_record_type(rt),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Discovered,
    HostnameAsc,
    LatencyAsc,
    TargetAsc,
}

impl SortOrder {
    pub const fn next(self) -> Self {
        match self {
            Self::Discovered => Self::HostnameAsc,
            Self::HostnameAsc => Self::LatencyAsc,
            Self::LatencyAsc => Self::TargetAsc,
            Self::TargetAsc => Self::Discovered,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Discovered => "Discovery",
            Self::HostnameAsc => "Host A→Z",
            Self::LatencyAsc => "Latency",
            Self::TargetAsc => "Target",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Results,
    Inspector,
    Logs,
}

impl FocusPane {
    pub const fn next(self) -> Self {
        match self {
            Self::Results => Self::Inspector,
            Self::Inspector => Self::Logs,
            Self::Logs => Self::Results,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportField {
    Format,
    Path,
}

#[derive(Debug, Clone)]
pub struct ExportModal {
    pub format: OutputFormat,
    pub path: String,
    pub active_field: ExportField,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigField {
    Domain,
    Wordlist,
    Consumers,
    Records,
    Wildcard,
}

impl ConfigField {
    pub const fn next(self) -> Self {
        match self {
            Self::Domain => Self::Wordlist,
            Self::Wordlist => Self::Consumers,
            Self::Consumers => Self::Records,
            Self::Records => Self::Wildcard,
            Self::Wildcard => Self::Domain,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Domain => Self::Wildcard,
            Self::Wordlist => Self::Domain,
            Self::Consumers => Self::Wordlist,
            Self::Records => Self::Consumers,
            Self::Wildcard => Self::Records,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewScanModal {
    pub domain: String,
    pub wordlist: String,
    pub consumers: String,
    pub records: [bool; 6], // A, AAAA, CNAME, TXT, MX, NS
    pub record_cursor: usize,
    pub check_wildcard: bool,
    pub active_field: ConfigField,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ModalState {
    None,
    Help,
    Export(ExportModal),
    NewScan(NewScanModal),
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub level: LogLevel,
    pub expires_at: Instant,
}

pub struct App {
    pub domain: String,
    pub wordlist_label: String,
    pub wordlist_path: PathBuf,
    pub resolvers: Vec<SocketAddr>,
    pub timeout: Duration,
    pub retries: usize,
    pub force_tld: bool,
    pub rate_limit_qps: Option<u64>,
    pub enabled_records: Vec<RecordType>,
    pub check_wildcard: bool,
    pub demo_mode: bool,

    pub status: ScanStatus,
    pub wildcard: WildcardProfile,
    pub stats: ScanStats,
    pub peak_qps: f64,
    pub qps_history: VecDeque<u64>,

    pub results: Vec<ScanResult>,
    pub filtered_indices: Vec<usize>,
    pub table_state: TableState,
    pub inspector_scroll: u16,
    pub log_scroll: u16,
    pub logs: VecDeque<LogEntry>,

    pub record_filter: RecordFilter,
    pub sort_order: SortOrder,
    pub search_query: String,
    pub search_active: bool,
    pub focus: FocusPane,
    pub modal: ModalState,
    pub toast: Option<Toast>,
    pub spinner_tick: usize,
    pub should_quit: bool,

    pub auto_export: Option<(PathBuf, OutputFormat)>,

    control: Option<ScanControl>,
    event_rx: Option<mpsc::UnboundedReceiver<ScanEvent>>,
    _demo_server: Option<MockDnsServer>,
}

pub struct AppInit {
    pub domain: Option<String>,
    pub wordlist_path: PathBuf,
    pub resolvers: Vec<SocketAddr>,
    pub consumers: usize,
    pub timeout: Duration,
    pub retries: usize,
    pub force_tld: bool,
    pub rate_limit_qps: Option<u64>,
    pub record_types: Vec<RecordType>,
    pub check_wildcard: bool,
    pub auto_export: Option<(PathBuf, OutputFormat)>,
    pub demo_mode: bool,
    pub demo_server: Option<MockDnsServer>,
}

impl App {
    pub fn new(init: AppInit) -> Self {
        let mut app = Self {
            domain: init.domain.clone().unwrap_or_default(),
            wordlist_label: init.wordlist_path.display().to_string(),
            wordlist_path: init.wordlist_path,
            resolvers: init.resolvers,
            timeout: init.timeout,
            retries: init.retries,
            force_tld: init.force_tld,
            rate_limit_qps: init.rate_limit_qps,
            enabled_records: init.record_types,
            check_wildcard: init.check_wildcard,
            demo_mode: init.demo_mode,

            status: ScanStatus::Idle,
            wildcard: WildcardProfile::default(),
            stats: ScanStats {
                concurrency: init.consumers,
                ..Default::default()
            },
            peak_qps: 0.0,
            qps_history: VecDeque::from(vec![0; SPARKLINE_CAPACITY]),

            results: Vec::new(),
            filtered_indices: Vec::new(),
            table_state: TableState::default(),
            inspector_scroll: 0,
            log_scroll: 0,
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),

            record_filter: RecordFilter::All,
            sort_order: SortOrder::Discovered,
            search_query: String::new(),
            search_active: false,
            focus: FocusPane::Results,
            modal: ModalState::None,
            toast: None,
            spinner_tick: 0,
            should_quit: false,
            auto_export: init.auto_export,

            control: None,
            event_rx: None,
            _demo_server: init.demo_server,
        };

        if let Some(ref d) = init.domain {
            app.start_scan_for(d.clone(), init.consumers);
        } else {
            app.push_log(
                LogLevel::Info,
                "Welcome to dnssearch v2.0! Enter a target domain to begin.",
            );
            app.open_new_scan_modal();
        }

        app
    }

    /// Start (or restart) an asynchronous scan using the current configuration.
    pub fn start_scan_for(&mut self, domain: String, consumers: usize) {
        if let Some(ctrl) = self.control.take() {
            ctrl.cancel();
        }

        let loaded = if self.demo_mode {
            builtin_wordlist()
        } else {
            match load_wordlist_with_fallback(&self.wordlist_path) {
                Ok(wl) => wl,
                Err(e) => {
                    self.push_log(
                        LogLevel::Warn,
                        format!("{e} — falling back to built-in wordlist"),
                    );
                    builtin_wordlist()
                }
            }
        };

        self.domain = domain.clone();
        self.wordlist_label = loaded.source_label.clone();
        self.results.clear();
        self.filtered_indices.clear();
        self.table_state.select(None);
        self.inspector_scroll = 0;
        self.wildcard = WildcardProfile::default();
        self.peak_qps = 0.0;
        self.qps_history = VecDeque::from(vec![0; SPARKLINE_CAPACITY]);
        self.stats = ScanStats {
            total: loaded.entries.len(),
            concurrency: consumers.max(1),
            ..Default::default()
        };

        let client = match DnsClient::new(self.resolvers.clone(), self.timeout, self.retries) {
            Ok(c) => c,
            Err(e) => {
                self.push_log(LogLevel::Error, format!("Failed to initialize DNS client: {e}"));
                self.status = ScanStatus::Idle;
                return;
            }
        };

        let cfg = ScanConfig {
            domain,
            wordlist: loaded.entries,
            record_types: self.enabled_records.clone(),
            consumers: consumers.max(1),
            check_wildcard: self.check_wildcard,
            rate_limit_qps: self.rate_limit_qps,
        };

        let (ctrl, rx) = spawn_scan(client, cfg);
        self.control = Some(ctrl);
        self.event_rx = Some(rx);
        self.status = ScanStatus::Scanning;

        if loaded.duplicates > 0 || loaded.skipped > 0 {
            self.push_log(
                LogLevel::Info,
                format!(
                    "Wordlist '{}': {} unique entries ({} dupes, {} skipped)",
                    loaded.source_label, self.stats.total, loaded.duplicates, loaded.skipped
                ),
            );
        }
    }

    /// Drain all pending events from the background scanner task without blocking.
    pub fn drain_scan_events(&mut self) {
        let mut events = Vec::new();
        if let Some(ref mut rx) = self.event_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }

        let mut results_added = false;
        for ev in events {
            match ev {
                ScanEvent::WildcardDetected(profile) => {
                    self.wildcard = profile;
                }
                ScanEvent::Result(res) => {
                    self.results.push(res);
                    results_added = true;
                }
                ScanEvent::Progress(snap) => {
                    self.update_qps(snap.current_qps);
                    self.stats = snap;
                }
                ScanEvent::Log(entry) => {
                    self.push_log_entry(entry);
                }
                ScanEvent::Finished(final_stats) => {
                    self.update_qps(final_stats.current_qps);
                    self.stats = final_stats;
                    self.status = ScanStatus::Completed;
                    self.event_rx = None;

                    if let Some((path, fmt)) = self.auto_export.clone() {
                        match export_results(&path, fmt, &self.results) {
                            Ok(()) => {
                                let msg = format!(
                                    "Auto-exported {} results to {}",
                                    self.results.len(),
                                    path.display()
                                );
                                self.push_log(LogLevel::Success, msg.clone());
                                self.set_toast(msg, LogLevel::Success);
                            }
                            Err(e) => {
                                let msg = format!("Auto-export failed: {e}");
                                self.push_log(LogLevel::Error, msg.clone());
                                self.set_toast(msg, LogLevel::Error);
                            }
                        }
                    }
                }
            }
        }

        if results_added {
            self.rebuild_filtered_indices();
        }
    }

    pub fn on_tick(&mut self) {
        self.spinner_tick = self.spinner_tick.wrapping_add(1);
        if let Some(ref t) = self.toast
            && Instant::now() >= t.expires_at
        {
            self.toast = None;
        }
    }

    fn update_qps(&mut self, qps: f64) {
        if qps > self.peak_qps {
            self.peak_qps = qps;
        }
        if self.qps_history.len() >= SPARKLINE_CAPACITY {
            self.qps_history.pop_front();
        }
        self.qps_history.push_back(qps.round().max(0.0) as u64);
    }

    pub fn push_log(&mut self, level: LogLevel, msg: impl Into<String>) {
        self.push_log_entry(LogEntry::new(level, msg));
    }

    fn push_log_entry(&mut self, entry: LogEntry) {
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, level: LogLevel) {
        self.toast = Some(Toast {
            message: msg.into(),
            level,
            expires_at: Instant::now() + Duration::from_secs(4),
        });
    }

    pub fn record_type_count(&self, filter: RecordFilter) -> usize {
        self.results.iter().filter(|r| filter.matches(r)).count()
    }

    pub fn selected_result(&self) -> Option<&ScanResult> {
        let idx = self.table_state.selected()?;
        let orig_idx = *self.filtered_indices.get(idx)?;
        self.results.get(orig_idx)
    }

    pub fn rebuild_filtered_indices(&mut self) {
        let prev_host = self.selected_result().map(|r| r.hostname.clone());
        let query = self.search_query.trim().to_ascii_lowercase();

        let mut indices: Vec<usize> = self
            .results
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if !self.record_filter.matches(r) {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                if r.hostname.to_ascii_lowercase().contains(&query) {
                    return true;
                }
                if r.a.iter().any(|ip| ip.to_string().contains(&query)) {
                    return true;
                }
                if r.aaaa
                    .iter()
                    .any(|ip| ip.to_string().to_ascii_lowercase().contains(&query))
                {
                    return true;
                }
                if r.cname
                    .as_ref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&query))
                {
                    return true;
                }
                if r.txt
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(&query))
                {
                    return true;
                }
                if r.mx
                    .iter()
                    .any(|m| m.exchange.to_ascii_lowercase().contains(&query))
                {
                    return true;
                }
                if r.ns
                    .iter()
                    .any(|n| n.to_ascii_lowercase().contains(&query))
                {
                    return true;
                }
                false
            })
            .map(|(i, _)| i)
            .collect();

        match self.sort_order {
            SortOrder::Discovered => {}
            SortOrder::HostnameAsc => {
                indices.sort_by(|a, b| self.results[*a].hostname.cmp(&self.results[*b].hostname));
            }
            SortOrder::LatencyAsc => {
                indices.sort_by_key(|i| self.results[*i].latency_ms);
            }
            SortOrder::TargetAsc => {
                indices.sort_by(|a, b| {
                    self.results[*a]
                        .primary_address()
                        .cmp(&self.results[*b].primary_address())
                });
            }
        }

        self.filtered_indices = indices;

        if self.filtered_indices.is_empty() {
            self.table_state.select(None);
        } else if let Some(host) = prev_host {
            if let Some(pos) = self
                .filtered_indices
                .iter()
                .position(|&i| self.results[i].hostname == host)
            {
                self.table_state.select(Some(pos));
            } else {
                self.table_state.select(Some(0));
            }
        } else if self.table_state.selected().is_none() {
            self.table_state.select(Some(0));
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        // Global Ctrl+C quit
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit();
            return;
        }

        // Modal takes priority
        match self.modal.clone() {
            ModalState::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('?' | 'q') | KeyCode::Enter
                ) {
                    self.modal = ModalState::None;
                }
                return;
            }
            ModalState::Export(modal) => {
                self.handle_export_modal_key(key, modal);
                return;
            }
            ModalState::NewScan(modal) => {
                self.handle_new_scan_modal_key(key, modal);
                return;
            }
            ModalState::None => {}
        }

        // Incremental search input mode
        if self.search_active {
            match key.code {
                KeyCode::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                    self.rebuild_filtered_indices();
                }
                KeyCode::Enter => {
                    self.search_active = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.rebuild_filtered_indices();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                    self.rebuild_filtered_indices();
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.quit(),
            KeyCode::Char('?') => self.modal = ModalState::Help,
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.rebuild_filtered_indices();
                }
            }
            KeyCode::Tab => {
                self.focus = self.focus.next();
            }
            KeyCode::Char(' ') | KeyCode::Char('p') => self.toggle_pause(),
            KeyCode::Char('+' | '=') => self.adjust_concurrency(8),
            KeyCode::Char('-' | '_') => self.adjust_concurrency(-8),
            KeyCode::Char('s') => {
                self.sort_order = self.sort_order.next();
                self.rebuild_filtered_indices();
                self.set_toast(
                    format!("Sorted by {}", self.sort_order.label()),
                    LogLevel::Info,
                );
            }
            KeyCode::Char('e') => self.open_export_modal(),
            KeyCode::Char('n') => self.open_new_scan_modal(),
            KeyCode::Char('1') => self.set_record_filter(RecordFilter::TABS[0]),
            KeyCode::Char('2') => self.set_record_filter(RecordFilter::TABS[1]),
            KeyCode::Char('3') => self.set_record_filter(RecordFilter::TABS[2]),
            KeyCode::Char('4') => self.set_record_filter(RecordFilter::TABS[3]),
            KeyCode::Char('5') => self.set_record_filter(RecordFilter::TABS[4]),
            KeyCode::Char('6') => self.set_record_filter(RecordFilter::TABS[5]),
            KeyCode::Char('7') => self.set_record_filter(RecordFilter::TABS[6]),
            KeyCode::Down | KeyCode::Char('j') => self.move_down(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_up(1),
            KeyCode::PageDown => self.move_down(15),
            KeyCode::PageUp => self.move_up(15),
            KeyCode::Home | KeyCode::Char('g') => self.select_first(),
            KeyCode::End | KeyCode::Char('G') => self.select_last(),
            _ => {}
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        if !matches!(self.modal, ModalState::None) {
            return;
        }
        match mouse.kind {
            MouseEventKind::ScrollDown => self.move_down(3),
            MouseEventKind::ScrollUp => self.move_up(3),
            _ => {}
        }
    }

    fn set_record_filter(&mut self, filter: RecordFilter) {
        self.record_filter = filter;
        self.inspector_scroll = 0;
        self.rebuild_filtered_indices();
    }

    fn move_down(&mut self, amount: usize) {
        match self.focus {
            FocusPane::Results => {
                let len = self.filtered_indices.len();
                if len == 0 {
                    return;
                }
                let cur = self.table_state.selected().unwrap_or(0);
                let next = (cur + amount).min(len - 1);
                self.table_state.select(Some(next));
                self.inspector_scroll = 0;
            }
            FocusPane::Inspector => {
                self.inspector_scroll = self.inspector_scroll.saturating_add(amount as u16);
            }
            FocusPane::Logs => {
                self.log_scroll = self.log_scroll.saturating_add(amount as u16);
            }
        }
    }

    fn move_up(&mut self, amount: usize) {
        match self.focus {
            FocusPane::Results => {
                if self.filtered_indices.is_empty() {
                    return;
                }
                let cur = self.table_state.selected().unwrap_or(0);
                let next = cur.saturating_sub(amount);
                self.table_state.select(Some(next));
                self.inspector_scroll = 0;
            }
            FocusPane::Inspector => {
                self.inspector_scroll = self.inspector_scroll.saturating_sub(amount as u16);
            }
            FocusPane::Logs => {
                self.log_scroll = self.log_scroll.saturating_sub(amount as u16);
            }
        }
    }

    fn select_first(&mut self) {
        if !self.filtered_indices.is_empty() {
            self.table_state.select(Some(0));
            self.inspector_scroll = 0;
        }
    }

    fn select_last(&mut self) {
        if !self.filtered_indices.is_empty() {
            self.table_state.select(Some(self.filtered_indices.len() - 1));
            self.inspector_scroll = 0;
        }
    }

    fn toggle_pause(&mut self) {
        let Some(ref ctrl) = self.control else {
            return;
        };
        if self.status == ScanStatus::Completed || self.status == ScanStatus::Idle {
            return;
        }
        let paused = ctrl.toggle_pause();
        if paused {
            self.status = ScanStatus::Paused;
            self.push_log(LogLevel::Warn, "Scan paused by user");
            self.set_toast("Scan paused — press Space to resume", LogLevel::Warn);
        } else {
            self.status = ScanStatus::Scanning;
            self.push_log(LogLevel::Info, "Scan resumed");
            self.set_toast("Scan resumed", LogLevel::Success);
        }
    }

    fn adjust_concurrency(&mut self, delta: isize) {
        let Some(ref ctrl) = self.control else {
            return;
        };
        let cur = ctrl.concurrency() as isize;
        let target = (cur + delta).clamp(1, 1024) as usize;
        let updated = ctrl.set_concurrency(target);
        self.stats.concurrency = updated;
        self.push_log(
            LogLevel::Info,
            format!("Concurrency adjusted to {updated} workers"),
        );
        self.set_toast(format!("Workers: {updated}"), LogLevel::Info);
    }

    fn open_export_modal(&mut self) {
        let safe_domain = if self.domain.is_empty() {
            "scan".to_string()
        } else {
            self.domain.replace('.', "_")
        };
        let default_fmt = OutputFormat::Json;
        let path = format!("dnssearch-{safe_domain}.{}", default_fmt.ext());
        self.modal = ModalState::Export(ExportModal {
            format: default_fmt,
            path,
            active_field: ExportField::Format,
        });
    }

    fn handle_export_modal_key(&mut self, key: KeyEvent, mut modal: ExportModal) {
        match key.code {
            KeyCode::Esc => {
                self.modal = ModalState::None;
                return;
            }
            KeyCode::Tab | KeyCode::Up | KeyCode::Down => {
                modal.active_field = match modal.active_field {
                    ExportField::Format => ExportField::Path,
                    ExportField::Path => ExportField::Format,
                };
            }
            KeyCode::Left | KeyCode::Right if modal.active_field == ExportField::Format => {
                let idx = OutputFormat::ALL
                    .iter()
                    .position(|f| *f == modal.format)
                    .unwrap_or(0);
                let next_idx = if key.code == KeyCode::Right {
                    (idx + 1) % OutputFormat::ALL.len()
                } else {
                    (idx + OutputFormat::ALL.len() - 1) % OutputFormat::ALL.len()
                };
                let new_fmt = OutputFormat::ALL[next_idx];
                // Update extension if path ends with known format extension
                for old_ext in [".json", ".csv", ".txt"] {
                    if let Some(stem) = modal.path.strip_suffix(old_ext) {
                        modal.path = format!("{stem}.{}", new_fmt.ext());
                        break;
                    }
                }
                modal.format = new_fmt;
            }
            KeyCode::Backspace if modal.active_field == ExportField::Path => {
                modal.path.pop();
            }
            KeyCode::Char(c) if modal.active_field == ExportField::Path => {
                modal.path.push(c);
            }
            KeyCode::Enter => {
                let path = PathBuf::from(modal.path.trim());
                if path.as_os_str().is_empty() {
                    self.set_toast("Filename cannot be empty", LogLevel::Error);
                } else {
                    match export_results(&path, modal.format, &self.results) {
                        Ok(()) => {
                            let msg = format!(
                                "Exported {} hosts ({}) -> {}",
                                self.results.len(),
                                modal.format.label(),
                                path.display()
                            );
                            self.push_log(LogLevel::Success, msg.clone());
                            self.set_toast(msg, LogLevel::Success);
                            self.modal = ModalState::None;
                            return;
                        }
                        Err(e) => {
                            let msg = format!("Export error: {e}");
                            self.push_log(LogLevel::Error, msg.clone());
                            self.set_toast(msg, LogLevel::Error);
                        }
                    }
                }
            }
            _ => {}
        }
        self.modal = ModalState::Export(modal);
    }

    pub fn open_new_scan_modal(&mut self) {
        let mut records = [false; 6];
        for (i, rt) in RecordType::ALL.iter().enumerate() {
            records[i] = self.enabled_records.contains(rt);
        }
        self.modal = ModalState::NewScan(NewScanModal {
            domain: self.domain.clone(),
            wordlist: self.wordlist_path.display().to_string(),
            consumers: self.stats.concurrency.max(1).to_string(),
            records,
            record_cursor: 0,
            check_wildcard: self.check_wildcard,
            active_field: ConfigField::Domain,
            error: None,
        });
    }

    fn handle_new_scan_modal_key(&mut self, key: KeyEvent, mut modal: NewScanModal) {
        match key.code {
            KeyCode::Esc => {
                self.modal = ModalState::None;
                return;
            }
            KeyCode::Tab | KeyCode::Down => {
                modal.active_field = modal.active_field.next();
                modal.error = None;
            }
            KeyCode::BackTab | KeyCode::Up => {
                modal.active_field = modal.active_field.prev();
                modal.error = None;
            }
            KeyCode::Left if modal.active_field == ConfigField::Records => {
                modal.record_cursor = (modal.record_cursor + 5) % 6;
            }
            KeyCode::Right if modal.active_field == ConfigField::Records => {
                modal.record_cursor = (modal.record_cursor + 1) % 6;
            }
            KeyCode::Char(' ') if modal.active_field == ConfigField::Records => {
                modal.records[modal.record_cursor] = !modal.records[modal.record_cursor];
            }
            KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right
                if modal.active_field == ConfigField::Wildcard =>
            {
                modal.check_wildcard = !modal.check_wildcard;
            }
            KeyCode::Backspace => match modal.active_field {
                ConfigField::Domain => {
                    modal.domain.pop();
                }
                ConfigField::Wordlist => {
                    modal.wordlist.pop();
                }
                ConfigField::Consumers => {
                    modal.consumers.pop();
                }
                _ => {}
            },
            KeyCode::Char(c) => match modal.active_field {
                ConfigField::Domain => {
                    modal.domain.push(c);
                    modal.error = None;
                }
                ConfigField::Wordlist => {
                    modal.wordlist.push(c);
                }
                ConfigField::Consumers if c.is_ascii_digit() => {
                    modal.consumers.push(c);
                }
                _ => {}
            },
            KeyCode::Enter => {
                let normalized = match normalize_domain(&modal.domain, self.force_tld) {
                    Ok(d) => d,
                    Err(e) => {
                        modal.error = Some(e);
                        self.modal = ModalState::NewScan(modal);
                        return;
                    }
                };
                let consumers = modal
                    .consumers
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v >= 1)
                    .unwrap_or(32);

                let mut chosen: Vec<RecordType> = RecordType::ALL
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &rt)| modal.records[i].then_some(rt))
                    .collect();
                if chosen.is_empty() {
                    chosen.push(RecordType::A);
                }

                self.wordlist_path = PathBuf::from(modal.wordlist.trim());
                self.enabled_records = chosen;
                self.check_wildcard = modal.check_wildcard;
                self.demo_mode = false;
                self.modal = ModalState::None;
                self.start_scan_for(normalized, consumers);
                return;
            }
            _ => {}
        }
        self.modal = ModalState::NewScan(modal);
    }

    pub fn quit(&mut self) {
        if let Some(ctrl) = self.control.take() {
            ctrl.cancel();
        }
        self.should_quit = true;
    }
}
