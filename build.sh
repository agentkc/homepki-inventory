#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
umask 077
GO_BIN="${GO_BIN:-go}"
RELEASE_GO="go1.27.5"

actual="$("$GO_BIN" env GOVERSION)"
if [[ "$actual" != "$RELEASE_GO" ]]; then
    echo "Release build requires $RELEASE_GO; found $actual" >&2
    exit 1
fi

export UCM_LAB_TEST=0
export UCM_CANONICAL_LAB_TEST=0
export HOMEPKI_PROVIDER_APP_BROWSER_TEST=0
export HOMEPKI_PROVIDER_APP_BROWSER_LIVE_TEST=0

"$GO_BIN" test -mod=readonly -count=1 ./...
"$GO_BIN" vet -mod=readonly ./...
mkdir -p build
CGO_ENABLED=0 "$GO_BIN" build -mod=readonly -trimpath -o build/homepkiinventory .
./build/homepkiinventory -introspect
sha256sum build/homepkiinventory
