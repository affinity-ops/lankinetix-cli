class Lankinetix < Formula
  desc "Local-first LAN & Wi-Fi forensics CLI, L2 Bridge (:8787) and read-only MCP server"
  homepage "https://lankinetix.com"
  version "3.2.8"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.8/lankinetix-cli-v3.2.8-macos-arm64.zip"
      sha256 "b8136d80ef52527b04a8089ca3597e386218c05c1025551c4ae6349b3b29ccdf"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.8/lankinetix-cli-v3.2.8-macos-x86_64.zip"
      sha256 "5af75d944fc4181b1f363315f758aa2467696cd34915393e9dc6d94e44065d54"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.8/lankinetix-cli-v3.2.8-linux-arm64.zip"
      sha256 "7b9cf3b0527dfde29d90d05ea55656f0095e9e4338205c3e82fb3874d3617610"
    end
    on_intel do
      url "https://github.com/affinity-ops/lankinetix-cli/releases/download/v3.2.8/lankinetix-cli-v3.2.8-linux-x64.zip"
      sha256 "4a203c3ac1ed9dd7da6c6a8bb478606ee3319fe63dab9096e1e70210cc503d76"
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
