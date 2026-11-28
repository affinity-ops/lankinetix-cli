class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.5"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-macos-arm64.zip"
      sha256 "66e41117aa141d06f60a427850a826d074fb5575fca621dfa960a6368c012bd8"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-macos-x86_64.zip"
      sha256 "c636e1412dc9b17799045de48bbdb40ea02e4374f9f53e8e3e91cc59a039ea7c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-linux-arm64.zip"
      sha256 "3ac27f09af7dbc513eea56fd43397c45403c5467d650e435659841d033e22b3d"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.5/lankinetix-cli-v3.2.5-linux-x64.zip"
      sha256 "e827d93343830931c0f50a84aeba0d65e76ba92cc5e5d8cb733dedaa2243e6b6"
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
