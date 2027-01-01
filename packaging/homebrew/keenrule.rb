# typed: false
# frozen_string_literal: true

# Homebrew formula for Keenrule (checksums verified against v0.6.0 SHA256SUMS.txt).
class Keenrule < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/keenrule/"
  version "0.6.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-apple-darwin.tar.gz"
      sha256 "467987fd1386b091601ef0dd36c89735fb575b9dd710ce02539cd30244733c52"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-apple-darwin.tar.gz"
      sha256 "691cf7a2f1b21611fb650cecae8af589cbf4865750c05f5f39201aceeed3b7a2"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "5e49755a10383d497102ba4f13870f8903117fe7ba08a1600bd570d35ad04eb3"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ad7ace3077ca893cbbcf83d96a8b099606200f2b9cbf4369f6b954aed99ffa50"
    end
  end

  def install
    bin.install "keenrule"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keenrule --version")
  end
end
