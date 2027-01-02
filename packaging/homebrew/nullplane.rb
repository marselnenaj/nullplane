class Nullplane < Formula
  desc "Local Agent Egress Firewall for AI agents across 7 protocols"
  homepage "https://nullplane.dev"
  version "0.9.2"
  license "Apache-2.0"

  # Populate each sha256 digest from the canonical release SHA256SUMS asset before publishing.
  on_macos do
    on_arm do
      url "https://github.com/marselnenaj/nullplane/releases/download/v#{version}/nullplane-darwin-arm64"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_DARWIN_ARM64"
    end

    on_intel do
      url "https://github.com/marselnenaj/nullplane/releases/download/v#{version}/nullplane-darwin-x86_64"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_DARWIN_X86_64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/marselnenaj/nullplane/releases/download/v#{version}/nullplane-linux-aarch64-musl"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_LINUX_AARCH64_MUSL"
    end

    on_intel do
      url "https://github.com/marselnenaj/nullplane/releases/download/v#{version}/nullplane-linux-x86_64-musl"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS_LINUX_X86_64_MUSL"
    end
  end

  def install
    asset = if OS.mac?
      Hardware::CPU.arm? ? "nullplane-darwin-arm64" : "nullplane-darwin-x86_64"
    else
      Hardware::CPU.arm? ? "nullplane-linux-aarch64-musl" : "nullplane-linux-x86_64-musl"
    end
    bin.install asset => "nullplane"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nullplane --version")
  end
end
