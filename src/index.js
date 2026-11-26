import crypto from "node:crypto";
import Resolver from "@forge/resolver";
import api, { route, storage } from "@forge/api";
import {
  classifyCommandRisk,
  scrubTerminalOutput,
  signApprovalTicket,
  buildJiraAuditAdf
} from "./gateway-core";

function issueStoreKey(issueKey) {
  return `unterm_issue_${String(issueKey || "UNKNOWN").toUpperCase()}`;
}

async function getIssueState(issueKey) {
  const data = await storage.get(issueStoreKey(issueKey));
  return data || { proposals: [], audits: [] };
}

async function saveIssueState(issueKey, state) {
  await storage.set(issueStoreKey(issueKey), {
    proposals: (state.proposals || []).slice(0, 25),
    audits: (state.audits || []).slice(0, 25)
  });
}

async function postJiraComment(issueKey, adfBody) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ body: adfBody })
  });
  return res.ok;
}

async function proposeCore({ issueKey, command, paneId = "pane-ops", rationale = "" }) {
  const risk = classifyCommandRisk(command);
  const proposal = {
    proposalId: "prop_" + crypto.randomBytes(6).toString("hex"),
    issueKey,
    command: String(command || "").trim(),
    paneId,
    rationale,
    riskLevel: risk.riskLevel,
    reason: risk.reason,
    status: !risk.allowed ? "BLOCKED" : (risk.requiresApproval ? "PENDING_APPROVAL" : "AUTO_APPROVED"),
    createdAt: new Date().toISOString(),
    ticket: null
  };

  if (proposal.status === "AUTO_APPROVED") {
    proposal.ticket = signApprovalTicket({
      issueKey,
      proposalId: proposal.proposalId,
      command: proposal.command,
      approver: "policy:read-only-allowlist",
      secret: process.env.UNTERM_GATEWAY_SECRET
    });
  }

  const state = await getIssueState(issueKey);
  state.proposals.unshift(proposal);
  await saveIssueState(issueKey, state);
  return proposal;
}

async function approveCore({ issueKey, proposalId, approver = "jira-user" }) {
  const state = await getIssueState(issueKey);
  const prop = state.proposals.find((p) => p.proposalId === proposalId);
  if (!prop) throw new Error(`Proposal ${proposalId} not found for ${issueKey}`);
  if (prop.riskLevel === "BLOCKED_DESTRUCTIVE") {
    throw new Error("Blocked destructive commands cannot be approved.");
  }
  prop.status = "APPROVED";
  prop.approvedBy = approver;
  prop.approvedAt = new Date().toISOString();
  prop.ticket = signApprovalTicket({
    issueKey,
    proposalId: prop.proposalId,
    command: prop.command,
    approver,
    secret: process.env.UNTERM_GATEWAY_SECRET
  });
  await saveIssueState(issueKey, state);
  return prop;
}

async function recordAuditCore({ issueKey, command, paneId = "pane-ops", exitCode = 0, output = "" }) {
  const scrubbed = scrubTerminalOutput(output);
  const entry = {
    auditId: "aud_" + crypto.randomBytes(6).toString("hex"),
    issueKey,
    command: String(command || "").trim(),
    paneId,
    exitCode: Number(exitCode || 0),
    output: scrubbed,
    timestamp: new Date().toISOString()
  };
  const state = await getIssueState(issueKey);
  state.audits.unshift(entry);
  await saveIssueState(issueKey, state);

  const commented = await postJiraComment(issueKey, buildJiraAuditAdf(entry)).catch(() => false);
  return { ...entry, postedToJira: commented };
}

const resolver = new Resolver();

resolver.define("getGatewayState", async ({ context }) => {
  const issueKey = context?.extension?.issue?.key;
  if (!issueKey) return { ok: false, error: "No Jira issue context." };
  const state = await getIssueState(issueKey);
  return { ok: true, issueKey, ...state };
});

resolver.define("proposeCommand", async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  return proposeCore({
    issueKey,
    command: payload?.command,
    paneId: payload?.paneId || "pane-ops",
    rationale: payload?.rationale || ""
  });
});

resolver.define("approveProposal", async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  const approver = context?.accountId || "jira-reviewer";
  return approveCore({ issueKey, proposalId: payload?.proposalId, approver });
});

resolver.define("recordAudit", async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  return recordAuditCore({
    issueKey,
    command: payload?.command,
    paneId: payload?.paneId,
    exitCode: payload?.exitCode,
    output: payload?.output
  });
});

export const handler = resolver.getDefinitions();

export async function proposeCommandHandler(event) {
  const p = event?.payload || event?.inputs || {};
  return proposeCore(p);
}

export async function approveCommandHandler(event) {
  const p = event?.payload || event?.inputs || {};
  return approveCore(p);
}

export async function recordAuditHandler(event) {
  const p = event?.payload || event?.inputs || {};
  return recordAuditCore(p);
}

export async function inspectAuditHandler(event) {
  const p = event?.payload || event?.inputs || {};
  const issueKey = p.issueKey;
  const issueRes = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,status,priority`);
  const issueData = issueRes.ok ? await issueRes.json() : null;
  const state = await getIssueState(issueKey);
  return {
    issueKey,
    summary: issueData?.fields?.summary || "",
    status: issueData?.fields?.status?.name || "",
    proposals: state.proposals,
    audits: state.audits
  };
}
