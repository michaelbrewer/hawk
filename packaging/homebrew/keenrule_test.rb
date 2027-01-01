# frozen_string_literal: true

require "minitest/autorun"

class KeenruleFormulaTest < Minitest::Test
  FORMULA_PATH = File.expand_path("keenrule.rb", __dir__)
  CARGO_TOML_PATH = File.expand_path("../../Cargo.toml", __dir__)

  def setup
    @formula = File.read(FORMULA_PATH)
    @cargo_toml = File.read(CARGO_TOML_PATH)
  end

  def test_version_matches_cargo_toml
    cargo_version = @cargo_toml[/^version\s*=\s*"([^"]+)"/, 1]
    formula_version = @formula[/^\s*version\s+"([^"]+)"/, 1]

    refute_nil cargo_version
    assert_equal cargo_version, formula_version
  end

  def test_release_urls_cover_all_unix_targets
    targets = %w[
      aarch64-apple-darwin
      x86_64-apple-darwin
      x86_64-unknown-linux-gnu
      aarch64-unknown-linux-gnu
    ]

    targets.each do |target|
      expected_url = "https://github.com/michaelbrewer/keenrule/releases/download/v\#{version}/keenrule-#{target}.tar.gz"
      assert_includes @formula, expected_url
    end
  end

  def test_formula_metadata_and_brew_test_block
    assert_includes @formula, 'license "MIT"'
    assert_includes @formula, 'bin.install "keenrule"'
    refute_includes @formula, "PLACEHOLDER_SHA256"
    assert_equal 4, @formula.scan(/sha256 "[0-9a-f]{64}"/).length
    assert_match(/test do\s+assert_match version\.to_s, shell_output\("#\{bin\}\/keenrule --version"\)\s+end/, @formula)
  end
end
