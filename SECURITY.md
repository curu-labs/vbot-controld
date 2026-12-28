# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| `0.1.x` (`main`) | :white_check_mark: |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please report suspected vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/curu-labs/vbot-controld/security/advisories/new)** on this repository.

When reporting an issue, please include:

1. Affected component (`cmd/controld`, `cmd/provisionerd`, `cmd/sandboxd`, `control/*`, `sandbox/*`, or `sandbox-provider/*`).
2. Step-by-step reproduction instructions or a minimal proof-of-concept test.
3. Potential impact (e.g., cross-user isolation bypass, SSRF bypass, workspace path escape, credential exposure, or XSS).

We aim to acknowledge reports within **72 hours** and coordinate remediation before public disclosure.

## Security Architecture Highlights

- **Zero-Secret Execution Sandboxes**: User credentials (GitHub/Gitea PATs, OAuth tokens, MCP headers, Feishu secrets, BYOK API keys) are encrypted at rest with **AES-256-GCM** inside the control plane and are never injected into workspace files or runner shell environments.
- **DNS-Rebinding SSRF Protection**: Outbound MCP, OAuth, Git forge, and custom LLM endpoints validate resolved IPs at socket dial time (`ecosystem/ssrf.go`), blocking loopback, RFC1918, link-local, and cloud metadata (`169.254.169.254`) ranges unless explicitly configured for isolated self-hosted deployments.
- **Workspace Confinement**: Both `vcoder-runner` (`WorkspaceGuard`) and `sandboxd` (`browser_upload`) enforce canonicalized path confinement and reject symlink/parent traversal outside `/workspace`.
- **Taint-Aware Outbound Approvals**: Untrusted external inputs (such as `WebSearch`) taint the active turn and automatically escalate subsequent mutating or outbound actions to require explicit human confirmation.
