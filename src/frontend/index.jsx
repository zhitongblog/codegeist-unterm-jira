import React, { useEffect, useState } from "react";
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  CodeBlock,
  Heading,
  Inline,
  SectionMessage,
  Stack,
  Text,
  TextArea,
  Textfield
} from "@forge/react";
import { invoke } from "@forge/bridge";

const App = () => {
  const [state, setState] = useState({ issueKey: "", proposals: [], audits: [] });
  const [cmd, setCmd] = useState("kubectl logs deploy/payments-api --tail=50");
  const [paneId, setPaneId] = useState("pane-ops-2");
  const [rationale, setRationale] = useState("Inspect recent 5xx errors for incident triage");
  const [sampleOutput, setSampleOutput] = useState("2026-11-26T12:00:01Z WARN retry timeout on upstream pool");
  const [msg, setMsg] = useState("");

  async function refresh() {
    const res = await invoke("getGatewayState");
    if (res?.ok) setState(res);
  }

  useEffect(() => {
    refresh();
  }, []);

  async function onPropose() {
    const prop = await invoke("proposeCommand", { command: cmd, paneId, rationale });
    setMsg(`Classified as ${prop.riskLevel} (${prop.status}): ${prop.reason}`);
    await refresh();
  }

  async function onApprove(proposalId) {
    const prop = await invoke("approveProposal", { proposalId });
    setMsg(`Approved! Issued Unterm execution ticket ${prop.ticket?.ticketId}.`);
    await refresh();
  }

  async function onRecordAudit() {
    const res = await invoke("recordAudit", {
      command: cmd,
      paneId,
      exitCode: 0,
      output: sampleOutput
    });
    setMsg(`Scrubbed terminal output archived (${res.auditId}) and posted to Jira comments.`);
    await refresh();
  }

  return (
    <Box padding="space.150">
      <Stack space="space.200">
        <Inline space="space.100" alignBlock="center">
          <Heading as="h3">Unterm Action Gateway</Heading>
          <Badge appearance="primary">MCP + Human-in-the-Loop</Badge>
        </Inline>
        <Text>
          Govern AI terminal commands for {state.issueKey || "this issue"} before Unterm executes them, and attach secret-scrubbed scrollback evidence directly to Jira.
        </Text>

        <Textfield label="Proposed Terminal Command" value={cmd} onChange={(e) => setCmd(e.target.value)} />
        <Inline space="space.100">
          <Textfield label="Target Unterm Pane" value={paneId} onChange={(e) => setPaneId(e.target.value)} />
          <Textfield label="Incident Rationale" value={rationale} onChange={(e) => setRationale(e.target.value)} />
        </Inline>
        <Inline space="space.100">
          <Button appearance="primary" onClick={onPropose}>Classify & Queue Command</Button>
          <Button onClick={refresh}>Refresh Audit State</Button>
        </Inline>

        {msg && <SectionMessage appearance="information"><Text>{msg}</Text></SectionMessage>}

        <Heading as="h4">Command Proposals ({state.proposals.length})</Heading>
        {state.proposals.slice(0, 5).map((p) => (
          <Box key={p.proposalId} padding="space.100">
            <Stack space="space.075">
              <Inline space="space.100" alignBlock="center">
                <Badge appearance={p.riskLevel === "BLOCKED_DESTRUCTIVE" ? "removed" : (p.riskLevel === "READ_ONLY_SAFE" ? "added" : "moved")}>
                  {p.riskLevel}
                </Badge>
                <Text>{p.status} {p.ticket ? `· Ticket ${p.ticket.ticketId}` : ""}</Text>
              </Inline>
              <CodeBlock language="bash" text={`[${p.paneId}] $ ${p.command}`} />
              {p.status === "PENDING_APPROVAL" && (
                <Button appearance="primary" onClick={() => onApprove(p.proposalId)}>
                  Approve & Sign Execution Ticket
                </Button>
              )}
            </Stack>
          </Box>
        ))}

        <Heading as="h4">Attach Scrubbed Scrollback Evidence</Heading>
        <TextArea value={sampleOutput} onChange={(e) => setSampleOutput(e.target.value)} minimumRows={3} />
        <Button onClick={onRecordAudit}>Scrub Secrets & Post Evidence to Jira</Button>

        {state.audits.length > 0 && (
          <CodeBlock language="json" text={JSON.stringify(state.audits.slice(0, 3), null, 2)} />
        )}
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(<App />);
