# typed: false
# frozen_string_literal: true

# Homebrew formula for Keenrule (checksums verified against v0.6.3 SHA256SUMS.txt).
class Keenrule < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/keenrule/"
  version "0.6.3"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-apple-darwin.tar.gz"
      sha256 "31c24156c0c1b79b19d0a2df7c82f4cda93cffefd972626a3404123da498a060"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-apple-darwin.tar.gz"
      sha256 "f94b59cd3d01c40b7ef9e288915b09152650dee7dd6c7bf92d1972437355034f"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "67204746f26e607e9397836309ac0686a2150287f302a72b38c3541d0cd96acd"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "88f39ca5f72967153acc664fd77cf5f950bbf85a9bab7dfa63eb3c681db3af04"
    end
  end

  def install
    bin.install "keenrule"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keenrule --version")
  end
end
