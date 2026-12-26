#!/usr/bin/env bash

set -euo pipefail
umask 077
export LC_ALL=C

test "$(id -u)" -ne 0 || {
    echo "STOP: Do not run as root."
    exit 1
}

test "$#" -eq 1 || {
    echo "Usage: $0 NEW_REPORT_DIRECTORY"
    exit 1
}

SCRIPT_DIR="$(
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
    pwd -P
)"

REPO="$(
    cd "$SCRIPT_DIR/.."
    pwd -P
)"

REPORT="$1"

case "$REPORT" in
    /*) ;;
    *) REPORT="$PWD/$REPORT" ;;
esac

test ! -e "$REPORT"

test ! -L "$REPORT"

CHROME="$(command -v google-chrome)"

test -x "$CHROME"

node -e '
    if (
        typeof WebSocket !== "function" ||
        typeof fetch !== "function"
    ) process.exit(1)
'

export UCM_LAB_TEST=0
export UCM_CANONICAL_LAB_TEST=0
export HOMEPKI_PRIVILEGED_TEST=0
export HOMEPKI_PROVIDER_TRUST_LAB_TEST=0
export HOMEPKI_PROVIDER_AUTH_LAB_TEST=0
export HOMEPKI_PROVIDER_RUNTIME_LAB_TEST=0
export HOMEPKI_PROVIDER_API_PRIVILEGED_TEST=0
export HOMEPKI_PROVIDER_API_DEADLINE_TEST=0
export HOMEPKI_PROVIDER_HTTP_LAB_TEST=0

unset UCM_LAB_KEY UCM_READONLY_KEY KEY

mkdir -m 700 -- "$REPORT"

REPORT="$(cd "$REPORT" && pwd -P)"

WORK="$(mktemp -d "$REPORT/.browser-work.XXXXXXXX")"

cleanup() {
    case "$WORK" in
        "$REPORT"/.browser-work.*)
            rm -rf -- "$WORK"
            ;;
        *)
            echo "Unexpected temporary directory" >&2
            return 1
            ;;
    esac
}

trap cleanup EXIT

mkdir -m 700 "$WORK/profile"

echo
echo "=== BROWSER ENVIRONMENT ==="

node --version

"$CHROME" --version

echo
echo "=== EPHEMERAL TLS CERTIFICATE ==="

openssl req \
    -x509 \
    -newkey rsa:2048 \
    -nodes \
    -days 1 \
    -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -keyout "$WORK/server.key" \
    -out "$WORK/server.crt" \
    >"$REPORT/certificate-generation.txt" 2>&1

chmod 600 "$WORK/server.key"

PIN="$(
    openssl x509 -in "$WORK/server.crt" -pubkey -noout |
    openssl pkey -pubin -outform DER |
    openssl dgst -sha256 -binary |
    openssl base64 -A
)"

test -n "$PIN"

HARNESS="$SCRIPT_DIR/provider_browser_qualification.cjs"

node --check "$HARNESS"

echo
echo "=== PERMANENT BROWSER QUALIFICATION ==="

timeout --kill-after=15s 180s \
    node "$HARNESS" \
        "$REPO" \
        "$REPORT" \
        "$WORK" \
        "$CHROME" \
        "$PIN" \
        2>&1 |
    tee "$REPORT/browser-tests.txt"

grep -Fx \
    'F13A-2B REAL-BROWSER TESTS: PASS' \
    "$REPORT/browser-tests.txt"

for screenshot in \
    desktop-locked.png \
    desktop-unlocked.png \
    desktop-second-provider.png \
    desktop-overview.png \
    desktop-expanded-evidence.png \
    desktop-filtered.png \
    desktop-page-navigation.png \
    tablet-page-navigation.png \
    mobile-unlocked.png \
    mobile-overview.png \
    mobile-filters.png \
    mobile-page-navigation.png
do
    test -s "$REPORT/$screenshot"
done

echo "All 12 screenshots: PASS"

test -s "$REPORT/synthetic-request-audit.json"

cleanup

trap - EXIT

test ! -e "$WORK"

echo "Temporary browser environment removed: PASS"

(
    cd "$REPORT"

    find . \
        -maxdepth 1 \
        -type f \
        ! -name SHA256SUMS \
        -print0 |
        sort -z |
        xargs -0 sha256sum > SHA256SUMS

    sha256sum -c SHA256SUMS
)

echo "REPORT_DIRECTORY=$REPORT"

echo "PERMANENT PROVIDER BROWSER QUALIFICATION: PASS"
