class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.9"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.9/lankinetix-cli-v3.2.9-macos-arm64.zip"
      sha256 "35b71e034b66eb7e531df59a9343e51f2022e8f74fff4877bb2e0b4b2553c9d6"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.9/lankinetix-cli-v3.2.9-macos-x86_64.zip"
      sha256 "90c6e70c0fa75f74e14be1c5669a564a19fc672137ed92732007c82cb984ea28"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.9/lankinetix-cli-v3.2.9-linux-arm64.zip"
      sha256 "0561981f5b15f1723221a0bcd7e99bf4febefb660bfc6cf6a5694c0a630a7148"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.9/lankinetix-cli-v3.2.9-linux-x64.zip"
      sha256 "6c1ad575d5c208b84cd906c4e77ce55b5e341f20a134d42d7150efe2c8c49bcd"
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
