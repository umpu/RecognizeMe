#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Installs the RecognizeMe PAM module so `sudo` offers a face check the way Touch ID does.
#
#   sudo bash Tools/PAM/install_pam_recognizeme.sh              # install or update
#   sudo bash Tools/PAM/install_pam_recognizeme.sh --uninstall  # remove and restore pam.d
#
# The module is a self-contained bundle in /usr/local/lib/pam and is referenced by its absolute
# path from /etc/pam.d/sudo_local, which /etc/pam.d/sudo includes first. Nothing inside /usr/lib
# or Apple's own pam.d files is touched, and every failure path in the module returns PAM_IGNORE,
# so the password prompt keeps working if the app is not running or the face check fails.

set -euo pipefail

MODULE_NAME="pam_recognizeme"
MODULE_DIR="/usr/local/lib/pam"
MODULE_PATH="$MODULE_DIR/$MODULE_NAME.so.2"
PAM_LOCAL_DIR="/etc/pam.d"
PAM_CONFIG="$PAM_LOCAL_DIR/sudo_local"
PAM_BACKUP="$PAM_LOCAL_DIR/sudo_local.recognizeme-backup"
PAM_RULE="auth       sufficient     $MODULE_PATH"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_FILE="$SOURCE_DIR/$MODULE_NAME.c"

log() {
    printf '%s\n' "$*"
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

# Used for explanations that must survive a wrapper which keeps only stderr (osascript).
warn() {
    printf '%s\n' "$*" >&2
}

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        fail "run this script with sudo: sudo bash $0 ${1:-}"
    fi
}

uninstall_module() {
    require_root --uninstall

    if [[ -f "$PAM_CONFIG" ]] && grep -qF "$MODULE_PATH" "$PAM_CONFIG"; then
        # Remove only our rule; a sudo_local created by someone else keeps everything else.
        grep -vF "$MODULE_PATH" "$PAM_CONFIG" > "$PAM_CONFIG.recognizeme-tmp" || true
        if grep -qvE '^\s*(#.*)?$' "$PAM_CONFIG.recognizeme-tmp"; then
            install -m 0644 -o root -g wheel "$PAM_CONFIG.recognizeme-tmp" "$PAM_CONFIG"
            log "removed the RecognizeMe rule from $PAM_CONFIG"
        else
            rm -f "$PAM_CONFIG"
            log "removed $PAM_CONFIG (it only held the RecognizeMe rule)"
        fi
        rm -f "$PAM_CONFIG.recognizeme-tmp"
    elif [[ -f "$PAM_BACKUP" ]]; then
        install -m 0644 -o root -g wheel "$PAM_BACKUP" "$PAM_CONFIG"
        rm -f "$PAM_BACKUP"
        log "restored $PAM_CONFIG from backup"
    else
        log "$PAM_CONFIG has no RecognizeMe rule; nothing to unwind there"
    fi

    if [[ -f "$MODULE_PATH" ]]; then
        rm -f "$MODULE_PATH"
        log "removed $MODULE_PATH"
    fi

    log "done: sudo asks for the password again"
}

install_module() {
    require_root
    [[ -f "$SOURCE_FILE" ]] || fail "source not found: $SOURCE_FILE"
    command -v clang >/dev/null 2>&1 || fail "clang not found; install the Xcode command line tools"

    # Fail before touching anything: on a Mac where System Integrity Protection covers
    # /etc/pam.d, even root cannot create sudo_local, and there is no way around that from here.
    local probe="$PAM_LOCAL_DIR/.recognizeme-write-probe"
    if ! touch "$probe" 2>/dev/null; then
        warn "This Mac does not allow writes inside $PAM_LOCAL_DIR, not even as root."
        warn "System Integrity Protection covers that directory, so the PAM hook cannot be"
        warn "registered. Nothing was installed and sudo still asks for the password."
        warn ""
        warn "Options:"
        warn "  - a Mac with /etc/pam.d writable performs the install as is"
        warn "    (macOS ships $PAM_LOCAL_DIR/sudo_local.template for exactly this hook);"
        warn "  - changing that protection means booting into Recovery and turning off"
        warn "    filesystem protections, which weakens the whole system — not done here."
        exit 1
    fi
    rm -f "$probe"

    local arch
    case "$(uname -m)" in
        arm64) arch="arm64" ;;
        x86_64) arch="x86_64" ;;
        *) fail "unsupported architecture: $(uname -m)" ;;
    esac

    local staging
    staging="$(mktemp -d /tmp/recognizeme-pam.XXXXXX)"
    trap 'rm -rf "$staging"' EXIT

    log "building $MODULE_NAME for $arch"
    clang -bundle -undefined dynamic_lookup -arch "$arch" \
        -Wall -Wextra -Werror -O2 \
        -o "$staging/$MODULE_NAME.so.2" "$SOURCE_FILE"

    # Ad-hoc signature: the module is loaded by setuid-root sudo, so it must at least be a valid
    # signed bundle; the path itself is root-owned and outside any user-writable directory.
    codesign --force --sign - --timestamp=none "$staging/$MODULE_NAME.so.2" >/dev/null 2>&1 \
        || fail "codesign failed for the module"

    install -d -m 0755 -o root -g wheel "$MODULE_DIR"
    install -m 0755 -o root -g wheel "$staging/$MODULE_NAME.so.2" "$MODULE_PATH"
    log "installed $MODULE_PATH"

    if [[ ! -f "$PAM_CONFIG" ]]; then
        cat > "$PAM_CONFIG" <<EOF
# Created by RecognizeMe: ask for a face check before the password.
# Remove this file, or run "sudo bash Tools/PAM/install_pam_recognizeme.sh --uninstall".
$PAM_RULE
EOF
        chmod 0644 "$PAM_CONFIG"
        chown root:wheel "$PAM_CONFIG"
        log "created $PAM_CONFIG"
    elif ! grep -qF "$MODULE_PATH" "$PAM_CONFIG"; then
        cp -p "$PAM_CONFIG" "$PAM_BACKUP"
        printf '%s\n' "$PAM_RULE" >> "$PAM_CONFIG"
        log "added the RecognizeMe rule to $PAM_CONFIG (previous file kept at $PAM_BACKUP)"
    else
        log "$PAM_CONFIG already contains the RecognizeMe rule"
    fi

    grep -qF "$MODULE_PATH" "$PAM_CONFIG" || fail "the rule is not in $PAM_CONFIG"
    [[ -x "$MODULE_PATH" || -r "$MODULE_PATH" ]] || fail "the module is not readable: $MODULE_PATH"

    log ""
    log "done. Try it in a new terminal:"
    log "  sudo -k; sudo -v"
    log "RecognizeMe shows its scanning window; the password prompt stays available as a fallback."
}

case "${1:-}" in
    --uninstall|-u)
        uninstall_module
        ;;
    ""|--install|-i)
        install_module
        ;;
    *)
        fail "unknown argument: $1 (expected --install or --uninstall)"
        ;;
esac
