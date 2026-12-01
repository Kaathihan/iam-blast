#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/.venv/bin/iam-blast"
if [[ ! -x "$CLI" ]]; then
  CLI="iam-blast"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Running iam-blast demo in ${WORK_DIR}..."
"$CLI" init-sample --out "${WORK_DIR}/tenant.json"
"$CLI" audit --input "${WORK_DIR}/tenant.json" --md "${WORK_DIR}/audit.md" || true
"$CLI" offboard --input "${WORK_DIR}/tenant.json" --user "bob.ops@contoso-msp.com" --md "${WORK_DIR}/offboard.md"

echo ""
echo "Generated files in ${WORK_DIR}:"
ls -lh "${WORK_DIR}"
