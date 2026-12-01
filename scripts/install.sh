#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

cd "$ROOT_DIR"
export CGO_ENABLED=1

go install -v -ldflags="-s -w" ./cmd/mkcert
go install -v -ldflags="-s -w" ./cmd/admin-panel
