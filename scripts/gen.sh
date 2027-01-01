#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
go run ./cmd/gen-spec \
  -in ../HonLader-console-bff/openapi/openapi.bundle.yaml \
  -out internal/tools/spec.json
