class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.5"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-macos-arm64.zip"
      sha256 "18f63bd4bf39dd96554e3c8352595252b81ec87cfa3b243071156f73414a5128"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-macos-x86_64.zip"
      sha256 "db8e2094ab2bf1a0ed31807dd8005aeff17530c9ac06d80e6e55913df43023d8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-linux-arm64.zip"
      sha256 "2ae6dda4dfc87a27f3178e4aad4c356afbe6223a95d473e6896dbceeedd3bceb"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-linux-x64.zip"
      sha256 "5b1d27017ddb8457f346e30732b181bf329cb9a8d9bfb256e01d1278fe9e90a2"
    end
  end

  def install
    chmod 0755, "lankinetix"
    libexec.install "lankinetix", "assets"
    bin.write_exec_script libexec/"lankinetix"
  end

  def caveats
    <<~EOS
      Quick start:
        lankinetix scan           # Safe-Mode LAN ARP + IPv6 discovery
        lankinetix --bridge       # Start TLS + HMAC L2 Bridge (:8787) with QR code
        lankinetix mcp            # Local read-only MCP server for Claude / Cursor / Windsurf

      Full Desktop (£29) & Commercial 3-Tech (£149/yr) GUI apps:
        https://lankinetix.com
    EOS
  end

  test do
    output = shell_output("#{bin}/lankinetix oui 00:03:93:11:22:33 --json")
    assert_match "Apple, Inc.", output
  end
end
