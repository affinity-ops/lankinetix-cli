class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.7"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.7/lankinetix-cli-v3.2.7-macos-arm64.zip"
      sha256 "2f47f41c45f4d8c77b9a18486f9a36f01e813ec97df520e0cd85f0f7468027f1"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.7/lankinetix-cli-v3.2.7-macos-x86_64.zip"
      sha256 "80afc739ba2e6399b6ade277ab7a2fc77b5d50ce17fcdcf55d200629a42bb5d1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.7/lankinetix-cli-v3.2.7-linux-arm64.zip"
      sha256 "222d1d6127878dffa4b554b14207a90372a71704ecb1c6f76532bc75cbbb2590"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.7/lankinetix-cli-v3.2.7-linux-x64.zip"
      sha256 "ae053275c458e390f3a7afb04ed3bb6bdbcc131e0bdcee95428491153b16a1e7"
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
