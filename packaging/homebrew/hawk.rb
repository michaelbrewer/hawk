# typed: false
# frozen_string_literal: true

# Homebrew formula for Hawk (checksums verified against v0.2.0 SHA256SUMS.txt).
class Hawk < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/hawk/"
  version "0.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-apple-darwin.tar.gz"
      sha256 "35e5a1675b08c1a05379ca4172599d0ef9895db560b8e41893ce686c6c135f2e"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-apple-darwin.tar.gz"
      sha256 "c0a2bfd92bdaa0ca7fca7778e4c79f82372870b61e8e0214bf4d0eada247ccf4"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "4504250cb7230879da39dd12ae0ef2ecd20443e869189d58d8677d046ebdd562"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "8c679d056e2674dcbc026a76fad45b0c899a2446b19f57979c91cf59fee30695"
    end
  end

  def install
    bin.install "hawk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hawk --version")
  end
end
