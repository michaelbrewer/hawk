# typed: false
# frozen_string_literal: true

# Homebrew formula for Hawk (checksums verified against v0.3.0 SHA256SUMS.txt).
class Hawk < Formula
  desc "Multi-language guardrail CLI for AI coding agents"
  homepage "https://michaelbrewer.github.io/hawk/"
  version "0.3.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-apple-darwin.tar.gz"
      sha256 "f5e365a8ea5cbc7384b402e66a291f62513d310acf932cf83aef5440058e415a"
    elsif Hardware::CPU.intel?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-apple-darwin.tar.gz"
      sha256 "17b393688756d92359fdfce200b09890b7ed4be61dab7d49d0bd55cc704c2747"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "f75299582ae0e246ab6bd8b039ce204e460382c847375793d6540aaa0d583f71"
    elsif Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/michaelbrewer/hawk/releases/download/v#{version}/hawk-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9f4afed6f6f872e3d70725eeadf72503b24e6e06d04fd16c467133700a640686"
    end
  end

  def install
    bin.install "hawk"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/hawk --version")
  end
end
