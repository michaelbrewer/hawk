# typed: false
# frozen_string_literal: true

# Homebrew formula for Keenrule (checksums verified against v0.6.1 SHA256SUMS.txt).
class Keenrule < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/keenrule/"
  version "0.6.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-apple-darwin.tar.gz"
      sha256 "a99318c769729a7ccb2411c297d560923e0795b27c55258029e6b4b98223943e"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-apple-darwin.tar.gz"
      sha256 "0107a31f0b0c853ceaa75e129b9f67694d70879b6d8717c4bf1d5e64bcc51743"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "440ced0fbe452eb15a6832163a6719e12db3e0acc2f636e1805cea795d325a05"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "7a3ef2e57e6c78f8840a9be6f6e1158ca820c9f71342485e15e6eb3626b97454"
    end
  end

  def install
    bin.install "keenrule"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keenrule --version")
  end
end
