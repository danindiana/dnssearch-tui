# Changelog

All notable changes to `dnssearch-tui` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-11-30

### Added
- **Interactive Ratatui TUI (`ratatui 0.30` + `crossterm 0.29`)**:
  - Live progress gauge with elapsed time, ETA, and real-time concurrency indicator.
  - Real-time QPS throughput `Sparkline` with current/peak QPS and average RTT latency.
  - Record-type breakdown counters (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`), hits, wildcards filtered, NXDOMAIN, and error metrics.
  - Filterable, sortable results table with colored record badges, scrollbar, keyboard (`j`/`k`/`↑`/`↓`/`PgUp`/`PgDn`/`g`/`G`), and mouse-wheel navigation.
  - Split **Record Inspector** displaying full record details and **Activity Log** streaming live scan milestones.
  - Interactive overlays: **Help (`?`)**, **Export (`e`)** to JSON/CSV/TXT, and **New Scan / Target Config (`n`)**.
  - Live controls: pause/resume (`Space`/`p`), dynamic worker scaling (`+`/`-`), incremental search (`/`), sort cycling (`s`), and record-type tabs (`1`–`7`).
- **Async Rust DNS Engine (`tokio`)**:
  - Zero-`unsafe` RFC 1035 / RFC 3596 wire-protocol encoder and decoder with compression-pointer loop protection (`MAX_POINTER_JUMPS = 32`).
  - Concurrent per-subdomain lookups for `A`, `AAAA`, `CNAME`, `TXT`, `MX`, and `NS`.
  - UDP queries with automatic TCP fallback on truncation (`TC` flag), configurable timeouts, retries with resolver rotation, `/etc/resolv.conf` auto-discovery, and custom `--resolvers`.
  - Optional QPS rate limiting (`--rate-limit`) and dynamic concurrency limiting (`DynamicLimiter`).
- **Built-in Offline Demo Mode (`--demo`)**: Spins up an in-process UDP mock DNS server populated with multi-record entries and a catch-all wildcard record.
- **Export Formats**: Pretty JSON, RFC-4180 escaped CSV, and plain text via CLI (`-o`, `--format`) or TUI modal.
- **Documentation & Visuals**: Custom SVG/PNG logo, Graphviz architecture/pipeline/wire/TUI diagrams (`.dot`, `.svg`, `.png`), CI and release GitHub Actions workflows.

### Changed
- Rewrote the original Go `evilsocket/dnssearch` v1.0.1 in Rust (Edition 2024).
- Replaced single-probe `reflect.DeepEqual` wildcard comparison with 3-probe, order-independent `BTreeSet` pool matching across `A`, `AAAA`, `CNAME`, and `TXT`.
- Changed `--force-tld` to default to `false` so enumerating nested subdomains (e.g., `corp.example.com`) works intuitively out of the box, while preserving `--force-tld` with two-part public suffix awareness.
- Upgraded `Dockerfile` to a multi-stage `rust:1.88-alpine` -> `alpine:latest` build.

### Fixed
- Eliminated the original Go nil-pointer panic when pressing `Ctrl+C` during wildcard detection.
- Removed dead/broken `fmt.Sprintf(strings.TrimRight(cname, "."))` code from v1.0.1.
- Fixed wordlist handling to trim whitespace, ignore `#` comments and invalid DNS labels, and deduplicate entries.
- Installed terminal-restoration panic hooks so raw mode / alternate screen never corrupt the user's shell.

## [1.0.1] - 2017-07-21 (Upstream `evilsocket/dnssearch`)
- Original Go implementation by Simone Margaritelli with basic `A`/`TXT`/`CNAME` lookups and single-probe wildcard detection.
