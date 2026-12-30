# typed: false
# frozen_string_literal: true

# Homebrew formula template for Hawk.
# Replace each PLACEHOLDER_SHA256_* value with the matching digest from
# SHA256SUMS.txt on the v0.2.0 GitHub Release before publishing to a tap.
class Hawk < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/hawk/"
  version "0.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-apple-darwin.tar.gz"
      # Replace with SHA-256 of hawk-aarch64-apple-darwin.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_DARWIN_ARM64"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-apple-darwin.tar.gz"
      # Replace with SHA-256 of hawk-x86_64-apple-darwin.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_DARWIN_X86_64"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-unknown-linux-gnu.tar.gz"
      # Replace with SHA-256 of hawk-x86_64-unknown-linux-gnu.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_LINUX_X86_64"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-unknown-linux-gnu.tar.gz"
      # Replace with SHA-256 of hawk-aarch64-unknown-linux-gnu.tar.gz from SHA256SUMS.txt
      sha256 "PLACEHOLDER_SHA256_LINUX_ARM64"
    end
  end

  def install
    bin.install "hawk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hawk --version")
  end
end
