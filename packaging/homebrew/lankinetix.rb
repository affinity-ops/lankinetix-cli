class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.4"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.4/lankinetix-cli-v3.2.4-macos-arm64.zip"
      sha256 "05403311a604d11f06e111b1d9d9d3b74070d78bc1e1bc5f57ef3372fcc43447"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.4/lankinetix-cli-v3.2.4-macos-x86_64.zip"
      sha256 "209b47ee56e3e457c567bcb7179cf84188d28deb797e5e8b042282a48ddbf0b1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.4/lankinetix-cli-v3.2.4-linux-arm64.zip"
      sha256 "6d31cc018bd2a8bd27d6fe7328a862a202c82b1e0e19738718e9f156ad0e4d18"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.4/lankinetix-cli-v3.2.4-linux-x64.zip"
      sha256 "ba675d8471d5fcc8276a971d19e4565d1edcbdcd5cf508664f3c34941ed6a813"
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
