#!/usr/bin/env bats

setup() {
  source "$BATS_TEST_DIRNAME/../scripts/deploy.sh"
}

@test "check_env validates target" {
  run check_env "production"
  assert_equal "$status" 0
  assert_equal "$output" "deploy-target:production"
}

# Intentional assertion-free test to exercise KEEN004.
@test "smoke run without assertion" {
  run check_env "staging"
}
