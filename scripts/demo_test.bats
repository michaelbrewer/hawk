#!/usr/bin/env bats

DEMO_SCRIPT="$BATS_TEST_DIRNAME/demo.sh"

@test "demo script exits 0 and catches KEEN001 KEEN002 KEEN005 KEEN006 KEEN007 KEEN008" {
  run bash "$DEMO_SCRIPT"
  [ "$status" -eq 0 ]
  [[ "$output" == *"KEEN001"* ]]
  [[ "$output" == *"KEEN002"* ]]
  [[ "$output" == *"KEEN005"* ]]
  [[ "$output" == *"KEEN006"* ]]
  [[ "$output" == *"KEEN007"* ]]
  [[ "$output" == *"KEEN008"* ]]
  [[ "$output" == *"Demo PASS (0 errors, 0 warnings)"* ]]
}

@test "demo script writes offline HTML dashboard when --dashboard is passed" {
  local report="$BATS_TEST_TMPDIR/keenrule-demo-report.html"
  run bash "$DEMO_SCRIPT" --dashboard "$report"
  [ "$status" -eq 0 ]
  [ -f "$report" ]
  run grep -q "KEEN007" "$report"
  [ "$status" -eq 0 ]
}

@test "demo script preserves temp directory when --keep is passed" {
  run bash "$DEMO_SCRIPT" --keep
  [ "$status" -eq 0 ]
  local kept_dir
  kept_dir="$(printf '%s\n' "$output" | sed -n 's/.*Kept demo repo at: //p')"
  [ -n "$kept_dir" ]
  [ -d "$kept_dir" ]
  rm -rf "$kept_dir"
}

@test "demo script prints usage with --help" {
  run bash "$DEMO_SCRIPT" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: scripts/demo.sh"* ]]
}

@test "demo script rejects unknown flag" {
  run bash "$DEMO_SCRIPT" --bogus-flag
  [ "$status" -ne 0 ]
  [[ "$output" == *"unknown option"* ]]
}

@test "demo script honors KEENRULE_BIN override" {
  local stub="$BATS_TEST_TMPDIR/fake-keenrule"
  printf '#!/usr/bin/env bash\nif [ "$1" = "--version" ]; then echo "keenrule 0.4.0-stub"; exit 0; fi\nexit 0\n' > "$stub"
  chmod +x "$stub"
  run env KEENRULE_BIN="$stub" bash "$DEMO_SCRIPT" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage: scripts/demo.sh"* ]]
}
