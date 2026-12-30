# typed: false
# frozen_string_literal: true

# Homebrew formula for Hawk (checksums verified against v0.1.0 SHA256SUMS.txt).
class Hawk < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/hawk/"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-apple-darwin.tar.gz"
      sha256 "63aea707218e1a7c63a210239d9509f7fa560f8987b65df02b5d85a4563077ec"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-apple-darwin.tar.gz"
      sha256 "c638aa55e1594ac84cde6ebe67d0efd94865cb106a13b90b0a0b7b22e739286e"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "d15863d2112c377dd5ab18e2bf2f6defacd7c63187ba2599ef91d4814a0af03e"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "e853c6a3690eab8ef6254cb08669faabb57398c9ee4c5338a5203fa945cad38f"
    end
  end

  def install
    bin.install "hawk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hawk --version")
  end
end
