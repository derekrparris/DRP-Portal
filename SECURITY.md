# Security Policy

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories
("Report a vulnerability" on the repository page). Do not open a public issue.
We aim to acknowledge within 72 hours.

## Threat model (summary)

DRP Portal is a remote-desktop client. The trust boundary is the Tailscale
tailnet (WireGuard) or the local network.

- **Transport confidentiality** comes from Tailscale when the embedded tsnet
  node is used. Direct LAN connections are unencrypted at the transport layer.
- **Protocol crypto is legacy.** Apple's Screen Sharing authentication
  (type 30: MD5 + AES; type 33/36: SRP-6a) and the AES-128-CBC + SHA-1 record
  layer are inherited from macOS and are treated as defense-in-depth only.
  Prefer SRP (33/36) over Apple DH (30) over VNC-DES (2) over None (1).
- **Credentials** are held in memory only in the Rust core and in the iOS
  Keychain in the app. They are never written to logs or diagnostics.
- **Tailscale node state** (node key) lives in Application Support, is
  excluded from backups, and is wiped on sign-out.

## Out of scope

- Attacks that require a compromised device or a compromised tailnet.
- Vulnerabilities in macOS Screen Sharing itself.
