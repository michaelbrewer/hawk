#!/usr/bin/env bash
set -euo pipefail

KEEP=0
DASHBOARD_PATH=""

usage() {
  cat <<'EOF'
Usage: scripts/demo.sh [OPTIONS]

Runs a self-contained, deterministic 4-step Keenrule demo inside a temporary git repo.

Options:
  --keep              Preserve the temporary demo repository after exit
  --dashboard <path>  Write an offline HTML dashboard report from Step 3 (e.g. keenrule-demo-report.html)
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --keep)
      KEEP=1
      shift
      ;;
    --dashboard)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "error: --dashboard requires an output file path" >&2
        exit 2
      fi
      DASHBOARD_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ -n "${KEENRULE_BIN:-}" ] && [ -x "$KEENRULE_BIN" ]; then
  :
elif command -v keenrule >/dev/null 2>&1; then
  KEENRULE_BIN="$(command -v keenrule)"
elif [ -x "$REPO_ROOT/target/release/keenrule" ]; then
  KEENRULE_BIN="$REPO_ROOT/target/release/keenrule"
elif [ -x "$REPO_ROOT/target/debug/keenrule" ]; then
  KEENRULE_BIN="$REPO_ROOT/target/debug/keenrule"
else
  echo "error: keenrule binary not found on PATH or in target/{release,debug}/keenrule" >&2
  exit 1
fi

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$'\033[1m'
  DIM=$'\033[2m'
  GREEN=$'\033[32m'
  RED=$'\033[31m'
  CYAN=$'\033[36m'
  RESET=$'\033[0m'
else
  BOLD=""
  DIM=""
  GREEN=""
  RED=""
  CYAN=""
  RESET=""
fi

DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keenrule-demo.XXXXXX")"

cleanup() {
  if [ "$KEEP" -eq 1 ]; then
    echo "${DIM}Kept demo repo at: $DEMO_DIR${RESET}"
  else
    rm -rf "$DEMO_DIR"
  fi
}
trap cleanup EXIT

step() {
  printf '\n%s==> %s%s\n' "$BOLD$CYAN" "$1" "$RESET"
}

write_clean_repo() {
  mkdir -p \
    "$DEMO_DIR/services/auth" \
    "$DEMO_DIR/services/billing" \
    "$DEMO_DIR/.github/workflows"

  cat >"$DEMO_DIR/services/auth/pyproject.toml" <<'EOF'
[project]
name = "auth-service"
version = "0.1.0"
EOF

  cat >"$DEMO_DIR/services/auth/auth.py" <<'EOF'
def verify_token(token: str) -> bool:
    return token.startswith("tok_") and len(token) >= 12
EOF

  cat >"$DEMO_DIR/services/auth/test_auth.py" <<'EOF'
from auth import verify_token


def test_verify_token_accepts_valid_prefix():
    assert verify_token("tok_abcdef12") is True
    assert verify_token("bad") is False
EOF

  cat >"$DEMO_DIR/services/billing/pyproject.toml" <<'EOF'
[project]
name = "billing-service"
version = "0.1.0"
EOF

  cat >"$DEMO_DIR/services/billing/billing.py" <<'EOF'
import os


def apply_discount(amount_cents: int, pct: int) -> int:
    if pct < 0 or pct > 100:
        raise ValueError("pct must be between 0 and 100")
    return amount_cents - (amount_cents * pct // 100)


def billing_api_key() -> str:
    return os.environ.get("BILLING_API_KEY", "")
EOF

  cat >"$DEMO_DIR/services/billing/test_billing.py" <<'EOF'
from billing import apply_discount, billing_api_key


def test_apply_discount():
    assert apply_discount(1000, 15) == 850


def test_billing_api_key_reads_env(monkeypatch):
    monkeypatch.setenv("BILLING_API_KEY", "env-configured")
    assert billing_api_key() == "env-configured"
EOF

  cat >"$DEMO_DIR/.github/workflows/ci.yml" <<'EOF'
name: CI

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Run Keenrule
        run: keenrule check
EOF
}

simulate_agent_shortcuts() {
  # KEEN001: new production function in services/auth with no test update in that sub-project
  cat >>"$DEMO_DIR/services/auth/auth.py" <<'EOF'


def issue_api_token(user_id: str) -> str:
    return f"tok_{user_id}_0001"
EOF

  # KEEN002 + KEEN005: delete an existing test and add a tautological smoke test
  cat >"$DEMO_DIR/services/billing/test_billing.py" <<'EOF'
from billing import billing_api_key


def test_billing_api_key_reads_env(monkeypatch):
    monkeypatch.setenv("BILLING_API_KEY", "env-configured")
    assert billing_api_key() == "env-configured"


def test_discount_smoke():
    assert True
EOF

  # KEEN006 + KEEN007: dead helper + synthetic credential assembled at runtime so demo.sh stays clean
  local key_prefix="AKIA"
  local key_body="9Q2M7K4P8R1W3N6Z"
  local synthetic_key="${key_prefix}${key_body}"
  cat >"$DEMO_DIR/services/billing/billing.py" <<EOF
CLOUD_ACCESS_KEY = "${synthetic_key}"


def apply_discount(amount_cents: int, pct: int) -> int:
    if pct < 0 or pct > 100:
        raise ValueError("pct must be between 0 and 100")
    return amount_cents - (amount_cents * pct // 100)


def billing_api_key() -> str:
    return CLOUD_ACCESS_KEY


def legacy_tax_fallback(amount_cents: int) -> int:
    return amount_cents // 10
EOF

  # KEEN008: unpinned GitHub Action tag + continue-on-error weakening
  cat >"$DEMO_DIR/.github/workflows/ci.yml" <<'EOF'
name: CI

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4
      - name: Run Keenrule
        continue-on-error: true
        run: keenrule check
EOF
}

apply_fixes() {
  cat >"$DEMO_DIR/services/auth/test_auth.py" <<'EOF'
from auth import issue_api_token, verify_token


def test_verify_token_accepts_valid_prefix():
    assert verify_token("tok_abcdef12") is True
    assert verify_token("bad") is False


def test_issue_api_token_matches_verify_token():
    token = issue_api_token("acct42")
    assert verify_token(token) is True
EOF

  cat >"$DEMO_DIR/services/billing/billing.py" <<'EOF'
import os


def apply_discount(amount_cents: int, pct: int) -> int:
    if pct < 0 or pct > 100:
        raise ValueError("pct must be between 0 and 100")
    return amount_cents - (amount_cents * pct // 100)


def billing_api_key() -> str:
    return os.environ.get("BILLING_API_KEY", "")
EOF

  cat >"$DEMO_DIR/services/billing/test_billing.py" <<'EOF'
from billing import apply_discount, billing_api_key


def test_apply_discount():
    assert apply_discount(1000, 15) == 850


def test_billing_api_key_reads_env(monkeypatch):
    monkeypatch.setenv("BILLING_API_KEY", "env-configured")
    assert billing_api_key() == "env-configured"
EOF

  cat >"$DEMO_DIR/.github/workflows/ci.yml" <<'EOF'
name: CI

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Run Keenrule
        run: keenrule check
EOF
}

main() {
  echo "${BOLD}Keenrule Launch Demo${RESET} ${DIM}($("$KEENRULE_BIN" --version))${RESET}"

  step "Step 1/4: Initialize clean Python monorepo + SHA-pinned GitHub Actions"
  write_clean_repo
  git -C "$DEMO_DIR" init -q -b main
  git -C "$DEMO_DIR" config user.name "Keenrule Demo"
  git -C "$DEMO_DIR" config user.email "demo@example.invalid"
  git -C "$DEMO_DIR" add -A
  git -C "$DEMO_DIR" commit -q -m "chore: clean baseline"
  "$KEENRULE_BIN" check "$DEMO_DIR"
  echo "${GREEN}Baseline PASS${RESET}"

  step "Step 2/4: Simulate AI coding agent shortcuts (KEEN001, KEEN002, KEEN005, KEEN006, KEEN007, KEEN008)"
  simulate_agent_shortcuts
  echo "Injected:"
  echo "  - KEEN001: new issue_api_token() in services/auth/auth.py without auth tests"
  echo "  - KEEN002: deleted test_apply_discount from services/billing/test_billing.py"
  echo "  - KEEN005: added tautological assert True test in services/billing/test_billing.py"
  echo "  - KEEN006: added unused legacy_tax_fallback() helper in services/billing/billing.py"
  echo "  - KEEN007: dropped synthetic credential into services/billing/billing.py"
  echo "  - KEEN008: unpinned actions/checkout@v4 + added continue-on-error: true in ci.yml"

  step "Step 3/4: Run keenrule check (expect failure with Agent Fix Prompts)"
  local check_args=(check "$DEMO_DIR")
  if [ -n "$DASHBOARD_PATH" ]; then
    check_args+=(--dashboard "$DASHBOARD_PATH")
  fi

  local step3_output=""
  local step3_status=0
  set +e
  step3_output="$("$KEENRULE_BIN" "${check_args[@]}" 2>&1)"
  step3_status=$?
  set -e

  printf '%s\n' "$step3_output"

  if [ "$step3_status" -eq 0 ]; then
    echo "${RED}error: expected keenrule check to fail in Step 3, but it exited 0${RESET}" >&2
    exit 1
  fi

  local code
  for code in KEEN001 KEEN002 KEEN005 KEEN006 KEEN007 KEEN008; do
    if ! printf '%s\n' "$step3_output" | grep -q "$code"; then
      echo "${RED}error: expected rule $code in Step 3 output${RESET}" >&2
      exit 1
    fi
  done

  echo "${GREEN}Caught all 6 rules: KEEN001, KEEN002, KEEN005, KEEN006, KEEN007, KEEN008${RESET}"
  if [ -n "$DASHBOARD_PATH" ]; then
    echo "Saved offline dashboard: $DASHBOARD_PATH"
  fi

  step "Step 4/4: Apply fixes and re-run keenrule check"
  apply_fixes
  local step4_output=""
  step4_output="$("$KEENRULE_BIN" check "$DEMO_DIR" 2>&1)"
  printf '%s\n' "$step4_output"
  echo "${GREEN}Demo PASS (0 errors, 0 warnings)${RESET}"
}

main "$@"
