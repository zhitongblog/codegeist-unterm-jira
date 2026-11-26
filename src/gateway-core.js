import crypto from "node:crypto";

const BLOCKED_PATTERNS = [
  { regex: /\brm\s+-[a-z]*r[a-z]*f\b/i, reason: "Recursive forced deletion (rm -rf) is blocked by Action Gateway." },
  { regex: /\b(mkfs|dd\s+if=|format\s+[a-z]:|shutdown|reboot)\b/i, reason: "Destructive disk or host power command is blocked." },
  { regex: /\b(drop\s+table|drop\s+database|truncate\s+table)\b/i, reason: "Destructive SQL DDL command is blocked." },
  { regex: /\bcurl\b[\s\S]*\|\s*(sh|bash|zsh|pwsh|powershell)\b/i, reason: "Piping remote scripts directly into a shell is blocked." },
  { regex: /\b(cat|type|printenv|env)\b[\s\S]*(\.env|id_rsa|credentials|secret)/i, reason: "Direct credential/secret file exfiltration is blocked." }
];

const READ_ONLY_PREFIXES = [
  "git status", "git log", "git diff", "git branch",
  "kubectl get", "kubectl describe", "kubectl logs",
  "docker ps", "docker logs", "docker stats",
  "systemctl status", "ps ", "top ", "df ", "free ", "uptime",
  "ss ", "netstat ", "ping ", "nslookup ", "dig ", "curl -I",
  "unterm-cli health", "unterm-cli panes", "unterm-cli audit"
];

export function classifyCommandRisk(command) {
  const cmd = String(command || "").trim();
  if (!cmd) {
    return { riskLevel: "BLOCKED_DESTRUCTIVE", allowed: false, requiresApproval: false, reason: "Empty command." };
  }
  for (const rule of BLOCKED_PATTERNS) {
    if (rule.regex.test(cmd)) {
      return {
        riskLevel: "BLOCKED_DESTRUCTIVE",
        allowed: false,
        requiresApproval: false,
        reason: rule.reason
      };
    }
  }
  const lower = cmd.toLowerCase();
  const hasChainOrWrite = /[;&|><`]|(\$\()/.test(cmd);
  if (!hasChainOrWrite && READ_ONLY_PREFIXES.some((p) => lower === p.trim() || lower.startsWith(p))) {
    return {
      riskLevel: "READ_ONLY_SAFE",
      allowed: true,
      requiresApproval: false,
      reason: "Matched read-only observability allowlist with no shell redirection or chaining."
    };
  }
  return {
    riskLevel: "REQUIRES_HUMAN_APPROVAL",
    allowed: true,
    requiresApproval: true,
    reason: "Mutating or non-allowlisted command requires explicit human-in-the-loop approval in Jira."
  };
}

export function scrubTerminalOutput(rawOutput) {
  let text = String(rawOutput || "");
  text = text
    .replace(/-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/\b(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}/gi, "$1[REDACTED_TOKEN]")
    .replace(/\b(sk-|ghp_|gho_|key_|wag_|AKIA)[A-Za-z0-9_\-]{10,}\b/g, "[REDACTED_KEY]")
    .replace(/\b(password|passwd|secret|api_key|token)\s*[:=]\s*["']?[^\s"'`]+["']?/gi, "$1=[REDACTED]");
  if (text.length > 4000) {
    text = text.slice(0, 4000) + "\n...[truncated by Unterm Action Gateway]";
  }
  return text;
}

export function signApprovalTicket({ issueKey, proposalId, command, approver, secret, expiresAt }) {
  const exp = expiresAt || Date.now() + 10 * 60 * 1000;
  const payload = `${issueKey}|${proposalId}|${command}|${approver}|${exp}`;
  const sig = crypto
    .createHmac("sha256", String(secret || "unterm-forge-ephemeral-signing-seed"))
    .update(payload)
    .digest("hex")
    .slice(0, 24);
  return {
    ticketId: `UNT-${proposalId.slice(-6).toUpperCase()}-${sig.slice(0, 12).toUpperCase()}`,
    signature: sig,
    expiresAt: new Date(exp).toISOString()
  };
}

export function buildJiraAuditAdf({ command, paneId, exitCode, output, timestamp }) {
  const statusLabel = exitCode === 0 ? "SUCCESS (exit 0)" : `FAILED (exit ${exitCode})`;
  return {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [
          { type: "text", text: "Unterm Action Gateway Audit Evidence — ", marks: [{ type: "strong" }] },
          { type: "text", text: `${statusLabel} | Pane: ${paneId || "unassigned"} | ${timestamp}` }
        ]
      },
      {
        type: "codeBlock",
        attrs: { language: "bash" },
        content: [{ type: "text", text: `$ ${command}\n\n${output}` }]
      }
    ]
  };
}
