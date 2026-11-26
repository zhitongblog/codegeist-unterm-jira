# Unterm Action Gateway for Jira (Codegeist 2026)

> **Track:** Software Teams ($15,000) + Bonus: Best App with Atlassian MCP ($1,500) & Best Rovo Agent ($1,500)

**Unterm Action Gateway for Jira** bridges **[Unterm](https://unterm.app)** (*a Rust + wgpu AI-native terminal kernel with 152 MCP methods and an Action Gateway*) directly into **Jira Cloud**, **Rovo**, and **Atlassian MCP**.

## Key Capabilities
- **Deterministic Risk Classifier (`BLOCKED_DESTRUCTIVE` / `REQUIRES_HUMAN_APPROVAL` / `READ_ONLY_SAFE`)**: Blocks dangerous commands (`rm -rf`, `curl | bash`, `DROP TABLE`, `.env` exfiltration), auto-approves safe read-only diagnostics, and holds mutating commands for explicit Jira human approval.
- **Cryptographic Execution Tickets**: Approved proposals issue short-lived HMAC-SHA256 execution tickets (`UNT-...`) tied to the Jira issue, command, approver, and pane ID.
- **Secret-Scrubbed Scrollback Audit Evidence**: Redacts private keys, Bearer tokens, API keys, and passwords before archiving audit trails in Forge Storage and posting structured ADF evidence comments to Jira.
- **Rovo Agent (`unterm-ops-agent`) + Atlassian MCP (`rovo:mcp`)**: Exposes all 4 governance tools to Rovo Studio and external MCP clients.

## Quick Verification
```bash
npm install
npm test
forge lint
forge register
forge deploy
forge install
```
