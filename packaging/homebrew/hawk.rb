# typed: false
# frozen_string_literal: true

# Homebrew formula for Hawk (checksums verified against v0.5.0 SHA256SUMS.txt).
class Hawk < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/hawk/"
  version "0.5.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-apple-darwin.tar.gz"
      sha256 "2433fbc3611756b5bed266164909125a4d678c27f722f52b80c30ead5ab53537"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-apple-darwin.tar.gz"
      sha256 "a80cff32eebe14358888aef7319d82520e6e57d09ee7fbf16f72abb70724820e"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "33d1f05638938225888629775b64bb6180ba47b3a88703cce9378b86e61119e7"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9f6e0e26dbd53413b100562a497f3a582d394f6fd95a09df514561aaecf2dc5b"
    end
  end

  def install
    bin.install "hawk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hawk --version")
  end
end
