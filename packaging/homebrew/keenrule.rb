# typed: false
# frozen_string_literal: true

# Homebrew formula for Keenrule (checksums verified against v0.6.2 SHA256SUMS.txt).
class Keenrule < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/keenrule/"
  version "0.6.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-apple-darwin.tar.gz"
      sha256 "86609ad185584cac9dc43d0c00f8c224e0cc2d37240d2f3e3fe1c41ecb54b11d"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-apple-darwin.tar.gz"
      sha256 "6c5e825e03dd976061aa60e0bd5045c6b12fa495867560ff66bbf783c5d4eba7"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "26e7dcddd3c61f4cc81cbe168c03f5048c6738d311da2596983ae9ae1443f5fa"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/keenrule/releases/download/v#{version}/keenrule-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d903494ebb9678d787a5058eba8baa34d85440519d339936c2f0517507bb04d3"
    end
  end

  def install
    bin.install "keenrule"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keenrule --version")
  end
end
