<p align="center">
  <img src="assets/logo.svg" alt="dnssearch-tui logo" width="820"/>
</p>

<p align="center">
  <a href="https://github.com/danindiana/dnssearch-tui/releases/latest">
    <img src="https://img.shields.io/github/v/release/danindiana/dnssearch-tui?style=for-the-badge&color=38bdf8&labelColor=0d1117" alt="Latest Release"/>
  </a>
  <a href="https://github.com/danindiana/dnssearch-tui/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/danindiana/dnssearch-tui/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0d1117" alt="CI Status"/>
  </a>
  <a href="https://www.rust-lang.org/">
    <img src="https://img.shields.io/badge/Rust-Edition%202024-f97316?style=for-the-badge&logo=rust&logoColor=white&labelColor=0d1117" alt="Rust Edition 2024"/>
  </a>
  <a href="https://ratatui.rs/">
    <img src="https://img.shields.io/badge/TUI-Ratatui%200.30-c084fc?style=for-the-badge&logo=gnometerminal&logoColor=white&labelColor=0d1117" alt="Powered by Ratatui"/>
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-GPL--3.0-34d399?style=for-the-badge&labelColor=0d1117" alt="License: GPL-3.0"/>
  </a>
  <a href="https://github.com/danindiana/dnssearch-tui/stargazers">
    <img src="https://img.shields.io/github/stars/danindiana/dnssearch-tui?style=for-the-badge&color=fbbf24&labelColor=0d1117" alt="GitHub Stars"/>
  </a>
</p>

<p align="center">
  <strong>High-concurrency async DNS subdomain enumeration written in Rust, paired with a real-time interactive <a href="https://ratatui.rs/">Ratatui</a> terminal dashboard.</strong>
</p>

---

## Table of Contents

- [Overview](#overview)
- [Screenshots](#screenshots)
- [What's New in v2.0.0](#whats-new-in-v200)
- [Features](#features)
- [Installation](#installation)
  - [Quick Install (Single `curl` Command)](#quick-install-single-curl-command)
  - [From Source (Cargo)](#from-source-cargo)
  - [Prebuilt Release Binaries](#prebuilt-release-binaries)
  - [Docker](#docker)
- [Quick Start](#quick-start)
- [Interactive TUI Guide](#interactive-tui-guide)
  - [Dashboard Regions](#dashboard-regions)
  - [Keybindings Reference](#keybindings-reference)
- [CLI Reference](#cli-reference)
- [Architecture & Diagrams](#architecture--diagrams)
  - [System Architecture](#system-architecture)
  - [Scan & Wildcard Filtering Pipeline](#scan--wildcard-filtering-pipeline)
  - [RFC 1035 DNS Wire Codec & Failover Flow](#rfc-1035-dns-wire-codec--failover-flow)
  - [Ratatui TUI State & Widget Architecture](#ratatui-tui-state--widget-architecture)
- [Technical Deep Dives](#technical-deep-dives)
  - [Order-Independent Wildcard Detection](#order-independent-wildcard-detection)
  - [Zero-Unsafe RFC 1035 DNS Codec](#zero-unsafe-rfc-1035-dns-codec)
  - [Dynamic Concurrency & Rate Limiting](#dynamic-concurrency--rate-limiting)
- [Output & Export Formats](#output--export-formats)
- [Development & Testing](#development--testing)
- [Release Versioning](#release-versioning)
- [Credits & License](#credits--license)

---

## Overview

`dnssearch-tui` is a ground-up Rust rewrite and major evolution of Simone Margaritelli's classic [evilsocket/dnssearch](https://github.com/evilsocket/dnssearch) subdomain enumeration utility.

It combines a fast, zero-`unsafe` asynchronous Tokio DNS engine with an expressive, keyboard-and-mouse-driven [Ratatui](https://ratatui.rs/) terminal UI—giving security engineers, SREs, and penetration testers real-time visibility into scan progress, query throughput, wildcard filtering, and multi-record DNS answers while still supporting clean, pipe-friendly headless output for automation.

> **Responsible Use Notice:** Only enumerate domains you own or have explicit written authorization to test.

---

## Screenshots

### Live Scanning Dashboard
Real-time progress gauge, QPS throughput sparkline, wildcard auto-filtering badge, sortable results table, full Record Inspector, and Activity Log:

<p align="center">
  <img src="assets/screenshots/tui-dashboard.png" alt="dnssearch-tui Live Scanning Dashboard" width="100%"/>
</p>

### Filtered Record View & Inspector
Filter instantly by record type (`1`–`7`) or live `/` search and inspect wrapped `TXT` (SPF/DMARC), `MX`, `CNAME`, `A`, `AAAA`, and `NS` details side-by-side:

<p align="center">
  <img src="assets/screenshots/tui-filtered-inspector.png" alt="dnssearch-tui Filtered View and Record Inspector" width="100%"/>
</p>

### Interactive Export & New Scan Modals

<table>
  <tr>
    <td width="50%">
      <p align="center"><strong>Export Modal (<code>e</code>) — JSON / CSV / TXT</strong></p>
      <img src="assets/screenshots/tui-export-modal.png" alt="Export Results Modal"/>
    </td>
    <td width="50%">
      <p align="center"><strong>New Scan / Target Config Modal (<code>n</code>)</strong></p>
      <img src="assets/screenshots/tui-new-scan-modal.png" alt="New Scan Configuration Modal"/>
    </td>
  </tr>
</table>

> Vector SVG sources are also available in [`assets/screenshots/`](assets/screenshots/) and can be regenerated directly from the real Ratatui renderer with `cargo run --example render_screenshots`.

---

## What's New in v2.0.0

Compared to the original Go `v1.0.1` codebase:

| Capability | Original `dnssearch` (Go v1.0.1) | `dnssearch-tui` (Rust v2.0.0) |
| --- | --- | --- |
| **User Interface** | Plain stdout prints | Interactive **Ratatui** TUI + auto-detected plain/piped mode |
| **DNS Concurrency** | Blocking goroutines (`net.Lookup*`, default 8) | Async Tokio tasks + live dynamic worker scaling (`+`/`-`) |
| **Supported Records** | `A`, `TXT`, `CNAME` (sequential) | `A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS` (queried concurrently) |
| **Wildcard Detection** | Single probe, order-sensitive `reflect.DeepEqual` on `A` only | 3x cryptographic random probes, order-independent `BTreeSet` pool across `A`/`AAAA`/`CNAME`/`TXT` |
| **DNS Transport** | OS resolver only, no timeout/retry/custom NS | Custom `--resolvers`, `/etc/resolv.conf` parser, UDP + automatic TCP fallback (`TC`), timeouts & retry rotation |
| **Wordlist Hygiene** | Raw line read | Trims whitespace, skips `#` comments & invalid DNS labels, deduplicates, includes built-in fallback list |
| **Export** | None | Pretty **JSON**, RFC-4180 **CSV**, and **Plain Text** (CLI & TUI modal) |
| **Signal & Crash Safety** | Nil-pointer crash on `Ctrl+C` during startup; dead `fmt.Sprintf` bug | Graceful cancellation + terminal-restoration panic hook |
| **Offline Demo & Testing** | None | Built-in `--demo` local mock UDP DNS server + 13 unit/integration/TUI tests |

---

## Features

- **Real-Time Ratatui Dashboard** — Dark neon-slate palette with progress gauge & ETA, live QPS sparkline, record-type tabs, incremental search, sortable results table, split Record Inspector, Activity Log, and interactive modals.
- **Full Multi-Record Enumeration** — Query `A`, `AAAA`, `CNAME`, `TXT`, `MX`, and `NS` simultaneously per candidate subdomain (or pass `--all`).
- **Smart Wildcard Filtering** — Automatically probes 3 random 128-bit hex subdomains before scanning and filters round-robin / rotating wildcard pools without dropping legitimate hosts.
- **Live Scan Control** — Pause/resume (`Space`), scale worker concurrency up or down live (`+`/`-`), export results mid-scan (`e`), or reconfigure and launch a new scan (`n`) without leaving the terminal.
- **Pipe-Ready Automation** — Automatically disables the TUI when stdout is not a TTY (or when `--no-tui` / `--plain` is passed), making it effortless to chain with `jq`, `httpx`, or CI pipelines.
- **Bundled Wordlist** — Ships with the full 129,407-entry `names.txt` wordlist plus a built-in 160-entry fallback list for quick checks and `--demo` mode.

---

## Installation

### Quick Install (Single `curl` Command)

Install the latest prebuilt release binary and the bundled 129,407-entry `names.txt` wordlist with SHA-256 checksum verification (Linux `x86_64` & macOS Apple Silicon, with automatic Cargo fallback on other platforms):

```sh
curl -fsSL https://raw.githubusercontent.com/danindiana/dnssearch-tui/main/install.sh | sh
```

Install a specific version or customize the install path:

```sh
curl -fsSL https://raw.githubusercontent.com/danindiana/dnssearch-tui/main/install.sh \
  | DNSSEARCH_VERSION=v2.0.0 DNSSEARCH_INSTALL_DIR=/usr/local/bin sh
```

The installer places `dnssearch` in `~/.local/bin` (by default) and `names.txt` in `~/.local/share/dnssearch/names.txt`, which `dnssearch` automatically discovers from any working directory.

### From Source (Cargo)

Requires **Rust 1.88+** (Edition 2024):

```bash
git clone https://github.com/danindiana/dnssearch-tui.git
cd dnssearch-tui
cargo build --release
```

The optimized binary is written to `./target/release/dnssearch`.

To install directly into `~/.cargo/bin`:

```bash
cargo install --path .
```

### Prebuilt Release Binaries

Download prebuilt archives and SHA-256 checksums for Linux, macOS, and Windows from the [GitHub Releases](https://github.com/danindiana/dnssearch-tui/releases) page.

### Docker

```bash
docker build -t dnssearch-tui .

# Run interactively with the Ratatui TUI
docker run -it --rm dnssearch-tui -d example.com --all

# Run the offline demo inside Docker
docker run -it --rm dnssearch-tui --demo
```

---

## Quick Start

```bash
# 1. Try the self-contained offline demo (in-process mock DNS + wildcard trap!)
./target/release/dnssearch --demo

# 2. Launch the interactive TUI target configuration modal (no arguments needed)
./target/release/dnssearch

# 3. Enumerate a domain with all record types and 64 async workers
./target/release/dnssearch -d example.com -w names.txt -c 64 --all

# 4. Use custom resolvers, rate limiting, and auto-export to JSON
./target/release/dnssearch -d example.com \
  --resolvers 1.1.1.1,8.8.8.8,9.9.9.9 \
  --all --rate-limit 200 -o results.json

# 5. Headless / scriptable mode (or pipe stdout to auto-disable TUI)
./target/release/dnssearch -d example.com --all --no-tui -o findings.csv
```

---

## Interactive TUI Guide

### Dashboard Regions

1. **Header Bar** — Displays the `DNSSEARCH` brand, version, target domain, active resolver count, wildcard status badge (`✓ NO WILDCARD` / `⚠ WILDCARD`), and live animated spinner (`⠋ SCANNING` / `⏸ PAUSED` / `✓ COMPLETE`).
2. **Telemetry Row (3 Panels)**:
   - **Progress**: Colored `Gauge` (`completed/total`, percentage), elapsed time, dynamic ETA, and current concurrency (`Workers`).
   - **Throughput (QPS)**: Rolling 64-tick Ratatui `Sparkline` plotting queries/sec over time, plus `Now`, `Peak`, and average RTT latency (`ms`).
   - **Telemetry**: Live counts for `Hits`, `WC Filtered`, `Err`, total `Queries`, `NX`, and per-record counters (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`).
3. **Filter & Sort Strip** — Interactive record-type filter tabs (`[1] All` through `[7] NS`) with live counts, incremental `/` search box (matches hostnames, IPs, CNAMEs, TXT, MX, NS), and current sort order.
4. **Main Split Workspace** *(auto-collapses cleanly on narrow terminals `< 90` cols)*:
   - **Discovered Subdomains Table**: Index, Hostname, color-coded Record Badges, Primary Answer, and color-coded RTT latency with a vertical scrollbar.
   - **Record Inspector**: Full expanded breakdown of the currently selected host (`A`, `AAAA`, `CNAME`, wrapped `TXT` records, `MX` preference + exchange, `NS`, timestamp).
   - **Activity Log**: Timestamped, color-coded feed of wildcard probe findings, concurrency adjustments, exports, warnings, and scan completion stats.
5. **Interactive Modals**:
   - **Help (`?`)**: Centered keybinding reference sheet.
   - **Export (`e`)**: Pick format (`JSON` / `CSV` / `TXT`), edit filename, and save immediately with toast confirmation.
   - **New Scan (`n`)**: Configure target domain, wordlist path, worker count, record-type toggles, and wildcard detection without exiting the app.

### Keybindings Reference

| Key | Action |
| --- | --- |
| `↑` / `↓` or `j` / `k` | Navigate table rows or scroll the focused pane |
| `Mouse Wheel` | Scroll discovered results up / down |
| `PgUp` / `PgDn` | Jump 15 rows up / down |
| `g` / `G` (or `Home` / `End`) | Jump to first / last discovered host |
| `Tab` | Cycle pane focus (`Results` → `Record Inspector` → `Activity Log`) |
| `1` – `7` | Filter table by record type (`All`, `A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`) |
| `/` | Enter live incremental search (`Enter` to lock, `Esc` to clear) |
| `s` | Cycle sort order (`Discovery` → `Host A→Z` → `Latency` → `Target`) |
| `Space` or `p` | Pause / resume active scan |
| `+` / `-` | Dynamically increase / decrease async workers by 8 |
| `e` | Open **Export Results** modal (`JSON` / `CSV` / `TXT`) |
| `n` | Open **New Scan / Target Config** modal |
| `?` | Toggle **Keyboard Shortcuts** help overlay |
| `q` or `Ctrl+C` | Gracefully cancel scan, restore terminal, and exit |

---

## CLI Reference

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--domain <DOMAIN>` | `-d` | *(none)* | Base domain to enumerate. Omit in a TTY to open the TUI config modal. |
| `--wordlist <PATH>` | `-w` | `names.txt` | Path to wordlist file (falls back to built-in 160-entry list if missing). |
| `--consumers <N>` | `-c` | `32` | Number of concurrent async workers (can be tuned live with `+`/`-`). |
| `--resolvers <LIST>` | `-r` | `/etc/resolv.conf` | Comma-separated DNS servers (`1.1.1.1,8.8.8.8:53,[2606:4700:4700::1111]:53`). |
| `--a <true\|false>` | | `true` | Query `A` (IPv4) records. |
| `--aaaa` | | `false` | Query `AAAA` (IPv6) records. |
| `--cname` | | `false` | Query `CNAME` records. |
| `--txt` | | `false` | Query `TXT` records. |
| `--mx` | | `false` | Query `MX` records. |
| `--ns` | | `false` | Query `NS` records. |
| `--all` | | `false` | Enable all 6 record types (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`). |
| `--force-tld` | | `false` | Extract apex domain (`TLD+1`, supporting common two-part TLDs like `.co.uk`). |
| `--timeout <MS>` | | `2000` | Per-query DNS timeout in milliseconds. |
| `--retries <N>` | | `1` | Retries on timeout or transient server error (rotates resolver per retry). |
| `--rate-limit <QPS>` | | *(unlimited)* | Optional cap on subdomain lookups per second. |
| `--no-wildcard` | | `false` | Skip automatic wildcard DNS detection. |
| `--no-tui` / `--plain` | | `false` | Plain streaming output mode (auto-enabled when stdout is piped). |
| `--output <FILE>` | `-o` | *(none)* | Export results to file automatically when the scan finishes. |
| `--format <FMT>` | | *(inferred)* | Output format: `json`, `csv`, or `txt` (inferred from `--output` extension). |
| `--demo` | | `false` | Run offline against a local in-process mock DNS server with wildcard trap. |

---

## Architecture & Diagrams

All architecture diagrams live in [`diagrams/`](diagrams/) as editable Graphviz `.dot` sources alongside pre-rendered `.svg` and high-DPI `.png` exports.

### System Architecture

> Sources: [`architecture.dot`](diagrams/architecture.dot) · [`architecture.svg`](diagrams/architecture.svg) · [`architecture.png`](diagrams/architecture.png)

<p align="center">
  <img src="diagrams/architecture.svg" alt="dnssearch-tui System Architecture"/>
</p>

### Scan & Wildcard Filtering Pipeline

> Sources: [`scan_pipeline.dot`](diagrams/scan_pipeline.dot) · [`scan_pipeline.svg`](diagrams/scan_pipeline.svg) · [`scan_pipeline.png`](diagrams/scan_pipeline.png)

<p align="center">
  <img src="diagrams/scan_pipeline.svg" alt="Scan and Wildcard Filtering Pipeline"/>
</p>

### RFC 1035 DNS Wire Codec & Failover Flow

> Sources: [`dns_wire_flow.dot`](diagrams/dns_wire_flow.dot) · [`dns_wire_flow.svg`](diagrams/dns_wire_flow.svg) · [`dns_wire_flow.png`](diagrams/dns_wire_flow.png)

<p align="center">
  <img src="diagrams/dns_wire_flow.svg" alt="RFC 1035 DNS Wire Codec and Failover Flow"/>
</p>

### Ratatui TUI State & Widget Architecture

> Sources: [`tui_layout.dot`](diagrams/tui_layout.dot) · [`tui_layout.svg`](diagrams/tui_layout.svg) · [`tui_layout.png`](diagrams/tui_layout.png)

<p align="center">
  <img src="diagrams/tui_layout.svg" alt="Ratatui TUI State and Widget Architecture"/>
</p>

---

## Technical Deep Dives

### Order-Independent Wildcard Detection

Many DNS providers configure catch-all wildcard records (`*.example.com`) backed by multiple round-robin IPs. Checking a single random probe with slice equality (`reflect.DeepEqual` in v1.0.1) fails whenever the resolver rotates the answer order (`[A, B]` vs `[B, A]`), flooding output with false positives.

`dnssearch-tui` solves this in [`src/wildcard.rs`](src/wildcard.rs):
1. Generates **3 distinct cryptographically random 128-bit hex subdomains** (`<32-hex>.<domain>`).
2. Queries all enabled wildcard-prone record types (`A`, `AAAA`, `CNAME`, `TXT`).
3. Collects all observed answers into order-independent `BTreeSet` pools (`WildcardProfile`).
4. Filters any candidate answer whose entire record set is contained within the detected wildcard pool, while keeping legitimate records that resolve to distinct IPs or targets.

### Zero-Unsafe RFC 1035 DNS Codec

[`src/dns/wire.rs`](src/dns/wire.rs) implements a clean, dependency-light RFC 1035 / RFC 3596 binary packet codec with zero `unsafe` blocks:
- Enforces DNS label (`<= 63` bytes) and wire-name (`<= 255` bytes) limits prior to transmission.
- Verifies response `QR=1` and matching 16-bit transaction IDs.
- Safely follows RFC 1035 name compression pointers with a hard cap (`MAX_POINTER_JUMPS = 32`) so malformed or hostile DNS packets can never cause infinite loops or panics.
- Automatically falls back from UDP to length-prefixed TCP whenever the server sets the truncation bit (`TC=1`), such as for large `TXT` record sets.

### Dynamic Concurrency & Rate Limiting

Instead of a static semaphore fixed at startup, [`src/scanner.rs`](src/scanner.rs) uses a custom `DynamicLimiter` built on `AtomicUsize` + `tokio::sync::Notify`. Pressing `+` or `-` in the TUI adjusts the active worker ceiling on the fly without restarting the scan or dropping in-flight queries.

---

## Output & Export Formats

- **JSON (`--format json`)**: Pretty-printed array of structured `ScanResult` objects containing `hostname`, `a`, `aaaa`, `cname`, `txt`, `mx`, `ns`, `latency_ms`, and RFC-3339 `discovered_at`.
- **CSV (`--format csv`)**: RFC-4180 properly quoted header + rows (`hostname,a,aaaa,cname,txt,mx,ns,latency_ms,discovered_at`), ready for spreadsheets or Pandas/DuckDB analysis.
- **Plain Text (`--format txt`)**: Human-readable aligned summary lines matching `--no-tui` stdout.

---

## Development & Testing

```bash
# Run all unit, integration (local UDP mock DNS), and Ratatui TestBackend render tests
cargo test

# Lint with strict warnings
cargo clippy --all-targets -- -D warnings

# Regenerate Graphviz SVG & PNG diagrams after editing diagrams/*.dot
for f in diagrams/*.dot; do
  base="${f%.dot}"
  dot -Tsvg "$f" -o "${base}.svg"
  dot -Tpng -Gdpi=200 "$f" -o "${base}.png"
done

# Regenerate PNG logo from SVG
rsvg-convert -w 1840 -h 520 assets/logo.svg -o assets/logo.png
```

---

## Release Versioning

This repository follows [Semantic Versioning](https://semver.org/) and maintains detailed release history in [CHANGELOG.md](CHANGELOG.md).

Pushing a version tag (`vX.Y.Z`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which automatically cross-builds release binaries for Linux, macOS, and Windows, generates SHA-256 checksums, and publishes a GitHub Release.

---

## Credits & License

- Original `dnssearch` concept and `names.txt` wordlist by **Simone Margaritelli** ([evilsocket/dnssearch](https://github.com/evilsocket/dnssearch)).
- Rust rewrite, async DNS engine, wildcard pool detection, Ratatui TUI, and diagrams by **danindiana**.
- Released under the **GNU General Public License v3.0** — see [LICENSE](LICENSE) for details.
