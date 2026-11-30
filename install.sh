#!/bin/sh
# Streamlined installer for dnssearch-tui
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/danindiana/dnssearch-tui/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/danindiana/dnssearch-tui/main/install.sh | DNSSEARCH_VERSION=v2.0.0 sh

set -eu

REPO="danindiana/dnssearch-tui"
BIN_NAME="dnssearch"
INSTALL_DIR="${DNSSEARCH_INSTALL_DIR:-$HOME/.local/bin}"
SHARE_DIR="${DNSSEARCH_SHARE_DIR:-$HOME/.local/share/dnssearch}"
VERSION="${DNSSEARCH_VERSION:-}"

# Pretty output helpers (disabled when not a TTY)
if [ -t 1 ]; then
    CYAN='\033[1;36m'
    GREEN='\033[1;32m'
    YELLOW='\033[1;33m'
    RED='\033[1;31m'
    RESET='\033[0m'
else
    CYAN=''
    GREEN=''
    YELLOW=''
    RED=''
    RESET=''
fi

info()  { printf "${CYAN}[dnssearch]${RESET} %s\n" "$1"; }
ok()    { printf "${GREEN}[   ok    ]${RESET} %s\n" "$1"; }
warn()  { printf "${YELLOW}[  warn   ]${RESET} %s\n" "$1" >&2; }
error() { printf "${RED}[  error  ]${RESET} %s\n" "$1" >&2; exit 1; }

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || error "Required command '$1' not found. Please install it and retry."
}

detect_target() {
    os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"

    case "$os" in
        linux)
            case "$arch" in
                x86_64|amd64) echo "x86_64-unknown-linux-gnu" ;;
                *) echo "unsupported:${os}/${arch}" ;;
            esac
            ;;
        darwin)
            case "$arch" in
                arm64|aarch64) echo "aarch64-apple-darwin" ;;
                *) echo "unsupported:${os}/${arch}" ;;
            esac
            ;;
        *)
            echo "unsupported:${os}/${arch}"
            ;;
    esac
}

resolve_latest_version() {
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    tag="$(curl -fsSL "$api_url" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "$tag" ]; then
        error "Failed to determine latest release tag from ${api_url}. You can specify DNSSEARCH_VERSION=v2.0.0 explicitly."
    fi
    echo "$tag"
}

verify_checksum() {
    archive_file="$1"
    checksum_file="$2"
    expected="$(awk '{print $1}' "$checksum_file")"
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_file" | awk '{print $1}')"
    else
        warn "Neither sha256sum nor shasum found — skipping SHA-256 verification."
        return 0
    fi

    if [ "$actual" != "$expected" ]; then
        error "SHA-256 checksum mismatch! Expected ${expected}, got ${actual}."
    fi
    ok "Verified SHA-256 checksum (${actual})"
}

fallback_cargo_install() {
    if command -v cargo >/dev/null 2>&1; then
        warn "No prebuilt archive for this platform — falling back to 'cargo install --git'."
        cargo install --git "https://github.com/${REPO}.git" --locked
        ok "Installed ${BIN_NAME} via Cargo!"
        exit 0
    else
        error "No prebuilt binary available for this platform and 'cargo' is not installed. Install Rust from https://rustup.rs and run: cargo install --git https://github.com/${REPO}.git"
    fi
}

main() {
    need_cmd curl
    need_cmd tar

    target="$(detect_target)"
    case "$target" in
        unsupported:*)
            warn "Platform ${target#unsupported:} does not have a prebuilt binary."
            fallback_cargo_install
            ;;
    esac

    if [ -z "$VERSION" ]; then
        info "Fetching latest release version for ${REPO}..."
        VERSION="$(resolve_latest_version)"
    fi

    asset="dnssearch-${VERSION}-${target}.tar.gz"
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    archive_url="${base_url}/${asset}"
    checksum_url="${archive_url}.sha256"

    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    info "Downloading ${asset} (${VERSION})..."
    if ! curl -fsSL "$archive_url" -o "${tmp_dir}/${asset}"; then
        warn "Failed to download prebuilt binary from ${archive_url}."
        fallback_cargo_install
    fi

    if curl -fsSL "$checksum_url" -o "${tmp_dir}/${asset}.sha256" 2>/dev/null; then
        verify_checksum "${tmp_dir}/${asset}" "${tmp_dir}/${asset}.sha256"
    else
        warn "Checksum file not found for ${asset} — continuing without checksum verification."
    fi

    info "Extracting archive..."
    tar -xzf "${tmp_dir}/${asset}" -C "$tmp_dir"

    extracted_dir="${tmp_dir}/dnssearch-${VERSION}-${target}"
    [ -f "${extracted_dir}/${BIN_NAME}" ] || error "Expected binary '${BIN_NAME}' not found inside archive."

    mkdir -p "$INSTALL_DIR" "$SHARE_DIR"
    cp "${extracted_dir}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"
    chmod +x "${INSTALL_DIR}/${BIN_NAME}"

    if [ -f "${extracted_dir}/names.txt" ]; then
        cp "${extracted_dir}/names.txt" "${SHARE_DIR}/names.txt"
        ok "Installed wordlist -> ${SHARE_DIR}/names.txt"
    fi

    ok "Installed ${BIN_NAME} ${VERSION} -> ${INSTALL_DIR}/${BIN_NAME}"

    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*)
            ;;
        *)
            warn "${INSTALL_DIR} is not in your PATH."
            printf "  Add it with:\n    export PATH=\"%s:\$PATH\"\n" "$INSTALL_DIR"
            ;;
    esac

    printf "\nRun the offline demo TUI right away:\n  %s --demo\n" "$BIN_NAME"
}

main "$@"
