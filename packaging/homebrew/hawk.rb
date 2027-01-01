# typed: false
# frozen_string_literal: true

# Homebrew formula for Hawk (checksums verified against v0.4.0 SHA256SUMS.txt).
class Hawk < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/hawk/"
  version "0.4.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-apple-darwin.tar.gz"
      sha256 "689641164772b757f7df298023bfae8ebb0dfbe66fe2b0076a022ab37bf47981"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-apple-darwin.tar.gz"
      sha256 "751fd3e35a80daae968107c802808f28d7bebd6f20ab278cd3caa261600da32d"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "5becbf7d0ec508d2858a59b1c20605e4ce123a0a16cfa1d55d3795ed603b4cbb"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "c772af6d2f1a786811c6491f40a8c83ad3dc060a2a7cc235f1717f217d15f78c"
    end
  end

  def install
    bin.install "hawk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hawk --version")
  end
end
