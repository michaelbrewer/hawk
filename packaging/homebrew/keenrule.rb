# typed: false
# frozen_string_literal: true

# Homebrew formula template for Keenrule.
# Replace each PLACEHOLDER_SHA256_* value with the matching digest from
# SHA256SUMS.txt on the v0.6.2 GitHub Release before publishing to a tap.
class Keenrule < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/keenrule/"
  version "0.6.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-apple-darwin.tar.gz"
      # Replace with SHA-256 of keenrule-aarch64-apple-darwin.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_DARWIN_ARM64"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-apple-darwin.tar.gz"
      # Replace with SHA-256 of keenrule-x86_64-apple-darwin.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_DARWIN_X86_64"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-unknown-linux-gnu.tar.gz"
      # Replace with SHA-256 of keenrule-x86_64-unknown-linux-gnu.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_LINUX_X86_64"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-unknown-linux-gnu.tar.gz"
      # Replace with SHA-256 of keenrule-aarch64-unknown-linux-gnu.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_LINUX_ARM64"
    end
  end

  def install
    bin.install "keenrule"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keenrule --version")
  end
end
