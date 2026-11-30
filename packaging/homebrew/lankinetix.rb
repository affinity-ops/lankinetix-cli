class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.6"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.6/lankinetix-cli-v3.2.6-macos-arm64.zip"
      sha256 "06f233a013256c92e81ee1938e17db94c49e8ce230afd2aaf303019d555232a9"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.6/lankinetix-cli-v3.2.6-macos-x86_64.zip"
      sha256 "86f07c9ba37db6b032d254cb7e575afc112dfdf1bd17b216c539f15d42822ea1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.6/lankinetix-cli-v3.2.6-linux-arm64.zip"
      sha256 "23c2e6265e54e0ba1dfd296fc38103465783305cac14a832a88d052a34aeac90"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.6/lankinetix-cli-v3.2.6-linux-x64.zip"
      sha256 "5d519b945e83c8d049617dfbeff85556f5deb8a79252d0cc7f0aa3b067d21da9"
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
