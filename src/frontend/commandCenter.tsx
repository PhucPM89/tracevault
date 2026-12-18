import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  xcss,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import type {
  BlastTier,
  ChainVerificationResult,
  ESignatureBlock,
  ReleaseVerdict,
} from '../core/types';

interface DashboardItem {
  issueKey: string;
  summary: string;
  riskClass: string;
  authorName: string;
  component: string;
  verdict: ReleaseVerdict;
  complianceScore: number;
  passedCount: number;
  totalGates: number;
  blastScore: number;
  blastTier: BlastTier;
  staleSops: number;
  blockerCount: number;
  currentSnapshotHash?: string;
  isDemoRecord: boolean;
}

interface IndustryPackOption {
  id: 'medtech' | 'aerospace' | 'fintech';
  label: string;
  standards: string;
}

interface DashboardPayload {
  meta?: {
    activeIndustryPack?: 'medtech' | 'aerospace' | 'fintech';
  };
  industryPacks?: IndustryPackOption[];
  summary: {
    totalChanges: number;
    cleared: number;
    inReview: number;
    blocked: number;
    ledgerBlocks: number;
    chainIntact: boolean;
  };
  chainVerification: ChainVerificationResult;
  ledger: ESignatureBlock[];
  items: DashboardItem[];
}

interface FdaDrillVector {
  id: string;
  vectorName: string;
  regulationRef: string;
  attackDescription: string;
  caught: boolean;
  enforcementLayer: string;
  evidence: string;
}

interface FdaDrillReport {
  executedAt: string;
  overallGrade: 'AUDIT-READY' | 'ACTION-REQUIRED';
  vectorsTested: number;
  vectorsBlocked: number;
  summary: string;
  vectors: FdaDrillVector[];
}

interface McpPreviewResult {
  ok: boolean;
  error?: string;
  toolName?: string;
  mcpServer?: string;
  appTag?: string;
  actionVerb?: string;
  issueKey?: string;
  latencyMs?: number;
  output?: unknown;
}

const MCP_TOOLS = [
  { id: 'check-change-compliance', label: 'check-change-compliance', desc: 'Evaluates all 6 deterministic regulatory gates (G1–G6) & returns verdict' },
  { id: 'get-blast-radius', label: 'get-blast-radius', desc: 'Traverses Teamwork Graph + Jira/Confluence links for downstream owners' },
  { id: 'verify-audit-chain', label: 'verify-audit-chain', desc: 'Recomputes SHA-256 hash chain from genesis #0 and returns intact boolean' },
  { id: 'create-signoff-plan', label: 'create-signoff-plan', desc: 'Generates ordered remediation checklist & eligible independent signers' },
  { id: 'run-fda-inspection-drill', label: 'run-fda-inspection-drill', desc: 'Executes 6-vector FDA 483 adversarial stress drill non-destructively' },
] as const;

const SKILL_MD_SNIPPET = `---
name: tracevault-regulatory-gate
mcp_server: tracevault-mcp-server
app_tag: trcvault
version: 3.0.0
---
# Pre-Merge Agent Workflow (Claude Code / Cursor / Rovo)
1. Call check-change-compliance({ issueKey })
2. If verdict !== "CLEARED", call get-blast-radius({ issueKey }) & create-signoff-plan({ issueKey })
3. Before release promotion, call verify-audit-chain({}) and confirm intact === true`;

const kpiCard = xcss({
  backgroundColor: 'elevation.surface.raised',
  padding: 'space.200',
  borderRadius: 'radius.medium',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
});

const chainCard = xcss({
  backgroundColor: 'elevation.surface.sunken',
  padding: 'space.150',
  borderRadius: 'radius.small',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
});

const verdictAppearance = (v: ReleaseVerdict) =>
  v === 'CLEARED' ? ('success' as const) : v === 'IN_REVIEW' ? ('inprogress' as const) : ('removed' as const);

const blastAppearance = (t: BlastTier) =>
  t === 'CRITICAL'
    ? ('removed' as const)
    : t === 'HIGH'
      ? ('moved' as const)
      : t === 'MODERATE'
        ? ('inprogress' as const)
        : ('success' as const);

const formatBlockBinding = (block: ESignatureBlock, currentSnap?: string) => {
  const isRevoked = Boolean(currentSnap && block.changeSnapshotHash !== currentSnap);
  const isRejected = block.decision === 'REJECTED';
  if (isRejected) {
    return {
      label: isRevoked ? 'REJECTED (Prior Rev)' : 'REJECTED',
      appearance: 'removed' as const,
      isBad: true,
    };
  }
  if (isRevoked) {
    return {
      label: 'REVOKED (Drift)',
      appearance: 'removed' as const,
      isBad: true,
    };
  }
  return {
    label: 'VALID',
    appearance: 'success' as const,
    isBad: false,
  };
};

const CommandCenterApp = () => {
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [busy, setBusy] = useState<boolean>(false);
  const [statusMessage, setStatusMessage] = useState<{
    appearance: 'information' | 'success' | 'warning' | 'error';
    title: string;
    body: string;
  } | null>(null);
  const [packetMarkdown, setPacketMarkdown] = useState<string | null>(null);
  const [drillReport, setDrillReport] = useState<FdaDrillReport | null>(null);
  const [selectedPack, setSelectedPack] = useState<'medtech' | 'aerospace' | 'fintech'>('medtech');
  const [mcpIssueKey, setMcpIssueKey] = useState<string>('MED-401');
  const [mcpPreview, setMcpPreview] = useState<McpPreviewResult | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    try {
      const res = await invoke<DashboardPayload>('getDashboard');
      setData(res);
      if (res.meta?.activeIndustryPack) {
        setSelectedPack(res.meta.activeIndustryPack);
      }
      if (res.items.length > 0) {
        setMcpIssueKey((prev) =>
          res.items.some((i) => i.issueKey === prev) ? prev : res.items[0].issueKey
        );
      }
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Failed to load TraceVault Command Center',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const handleSeedDemo = async (
    resetAll: boolean,
    packOverride?: 'medtech' | 'aerospace' | 'fintech'
  ) => {
    const pack = packOverride ?? selectedPack;
    setSelectedPack(pack);
    setBusy(true);
    try {
      const res = await invoke<{
        ok: boolean;
        changesCount: number;
        ledgerBlocks: number;
        industryPack: string;
      }>('seedDemo', { resetAll, industryPack: pack });
      setStatusMessage({
        appearance: 'success',
        title: `Loaded ${pack.toUpperCase()} Regulation Pack`,
        body: `Loaded ${res.changesCount} regulated change requests and ${res.ledgerBlocks} verified SHA-256 signature blocks for ${pack.toUpperCase()} (live Jira records & revoked signatures strictly preserved).`,
      });
      setPacketMarkdown(null);
      await loadDashboard();
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Failed to load regulation pack',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyChain = async () => {
    setBusy(true);
    try {
      const res = await invoke<ChainVerificationResult>('verifyChain');
      setStatusMessage({
        appearance: res.intact ? 'success' : 'error',
        title: res.intact ? 'SHA-256 Chain Cryptographically Verified' : 'Audit Chain Tamper Alert',
        body: `${res.reason} Head hash: ${res.headHash.slice(0, 24)}...`,
      });
      await loadDashboard();
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Chain verification error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateTamper = async () => {
    setBusy(true);
    try {
      const res = await invoke<{
        simulated: boolean;
        targetIndex: number;
        tamperedField: string;
        verification: ChainVerificationResult;
      }>('simulateTamper', { targetIndex: 0 });
      setStatusMessage({
        appearance: 'warning',
        title: 'Non-Destructive 1-Byte Tamper Test Passed (Breach Detected Instantly)',
        body: res.simulated
          ? `Injected 1 unauthorized edit into block #${res.targetIndex} (${res.tamperedField}) in memory → Verifier returned intact=${String(res.verification.intact)}: ${res.verification.reason}`
          : 'Ledger has 0 blocks; load a regulation pack first to simulate tamper detection.',
      });
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Tamper simulation error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleExportPacket = async (issueKey: string) => {
    setBusy(true);
    try {
      const res = await invoke<{
        ok: boolean;
        error?: string;
        packet?: { packetId: string; markdown: string };
      }>('exportEvidencePacket', { issueKey });
      if (res.ok && res.packet) {
        setPacketMarkdown(res.packet.markdown);
        setStatusMessage({
          appearance: 'information',
          title: `Exported ${res.packet.packetId}`,
          body: `Inspection-ready FDA 21 CFR Part 11 / ISO 13485 evidence dossier compiled for ${issueKey}.`,
        });
      } else {
        setStatusMessage({
          appearance: 'error',
          title: `Evidence Packet Export Failed (${issueKey})`,
          body: res.error ?? 'Unable to compile auditor evidence packet.',
        });
      }
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Evidence packet export error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRunFdaDrill = async () => {
    setBusy(true);
    try {
      const res = await invoke<FdaDrillReport>('runFdaDrill');
      setDrillReport(res);
      setStatusMessage({
        appearance: res.overallGrade === 'AUDIT-READY' ? 'success' : 'error',
        title: `FDA 483 Adversarial Inspection Drill: ${res.overallGrade} (${res.vectorsBlocked}/${res.vectorsTested} Blocked)`,
        body: res.summary,
      });
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'FDA 483 drill error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleTestWorkflowLock = async (issueKey: string) => {
    setBusy(true);
    try {
      const res = await invoke<{
        issueKey: string;
        transitionName: string;
        result: boolean;
        errorMessage?: string;
      }>('testWorkflowLock', { issueKey, transitionName: 'Release to Production', toStatusName: 'Done' });
      setStatusMessage({
        appearance: res.result ? 'success' : 'warning',
        title: res.result
          ? `Workflow Validator ALLOWED Release (${res.issueKey})`
          : `Workflow Validator HARD-BLOCKED Release (${res.issueKey})`,
        body: res.result
          ? `All 6 FDA 21 CFR Part 11 gates & SHA-256 signatures verified. Jira transition "${res.transitionName}" is unlocked.`
          : res.errorMessage ?? 'Transition rejected by TraceVault Release Lock.',
      });
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Workflow lock test error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleProvisionLiveJira = async () => {
    setBusy(true);
    try {
      const res = await invoke<{
        ok: boolean;
        projectKey?: string;
        linksCreated?: number;
        created: Array<{ liveKey: string; initialVerdict: string }>;
        message: string;
      }>('provisionLiveJira', { industryPack: selectedPack });
      setStatusMessage({
        appearance: res.ok ? 'success' : 'warning',
        title: res.ok
          ? `Provisioned ${res.created.length} Real ${selectedPack.toUpperCase()} Jira Tickets in ${res.projectKey} (${res.linksCreated ?? 0} Graph Links)`
          : 'Live Jira Provisioning Notice',
        body: res.message,
      });
      if (res.ok) {
        await loadDashboard();
      }
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: 'Live Jira provisioning error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRunMcpTool = async (toolName: string) => {
    setBusy(true);
    try {
      const res = await invoke<McpPreviewResult>('runMcpToolPreview', {
        toolName,
        issueKey: mcpIssueKey,
      });
      setMcpPreview(res);
      const scopeLabel = res.issueKey ? ` on ${res.issueKey}` : ' (full vault)';
      setStatusMessage({
        appearance: res.ok ? 'success' : 'error',
        title: res.ok
          ? `Atlassian MCP Tool "${toolName}" Executed (${res.latencyMs}ms)`
          : `MCP Tool Error (${toolName})`,
        body: res.ok
          ? `Invoked deterministic rovo:mcp handler${scopeLabel} via tracevault-mcp-server (tag: trcvault). Inspect full JSON payload below.`
          : res.error ?? 'Unknown error invoking MCP tool.',
      });
    } catch (err) {
      setStatusMessage({
        appearance: 'error',
        title: `MCP tool invocation failed (${toolName})`,
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) {
    return (
      <Box padding="space.300">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="large" />
          <Text>Loading TraceVault v3.0 Regulatory Command Center...</Text>
        </Inline>
      </Box>
    );
  }

  if (!data) {
    return (
      <SectionMessage appearance="error" title="Unavailable">
        <Text>Unable to initialize TraceVault Command Center.</Text>
      </SectionMessage>
    );
  }

  const snapshotByKey = new Map<string, string>();
  for (const item of data.items) {
    if (item.currentSnapshotHash) {
      snapshotByKey.set(item.issueKey, item.currentSnapshotHash);
    }
  }

  const avgComplianceScore =
    data.items.length > 0
      ? Math.round(
          data.items.reduce((acc, item) => acc + item.complianceScore, 0) / data.items.length
        )
      : 0;

  const mcpIssueOptions = data.items.map((item) => ({
    label: `${item.issueKey} (${item.isDemoRecord ? 'Pack' : 'LIVE'} · ${item.verdict})`,
    value: item.issueKey,
  }));

  const changeRows = data.items.map((item) => ({
    key: item.issueKey,
    cells: [
      {
        key: 'key',
        content: (
          <Inline space="space.050" alignBlock="center">
            <Text weight="semibold">{item.issueKey}</Text>
            {!item.isDemoRecord && <Lozenge appearance="new">LIVE</Lozenge>}
          </Inline>
        ),
      },
      { key: 'summary', content: <Text>{item.summary}</Text> },
      { key: 'class', content: <Lozenge appearance="new">{item.riskClass}</Lozenge> },
      { key: 'verdict', content: <Lozenge appearance={verdictAppearance(item.verdict)} isBold>{item.verdict}</Lozenge> },
      {
        key: 'gates',
        content: (
          <Stack space="space.050">
            <Badge appearance={item.passedCount === item.totalGates ? 'added' : 'important'}>
              {item.passedCount}/{item.totalGates} ({item.complianceScore}%)
            </Badge>
            <ProgressBar value={item.complianceScore / 100} />
          </Stack>
        ),
      },
      { key: 'blast', content: <Lozenge appearance={blastAppearance(item.blastTier)}>{item.blastTier} ({item.blastScore})</Lozenge> },
      {
        key: 'export',
        content: (
          <Inline space="space.050">
            <Button
              appearance="subtle"
              isDisabled={busy}
              onClick={() => void handleTestWorkflowLock(item.issueKey)}
            >
              Test Lock
            </Button>
            <Button
              appearance="subtle"
              isDisabled={busy}
              onClick={() => void handleExportPacket(item.issueKey)}
            >
              Audit Packet
            </Button>
          </Inline>
        ),
      },
    ],
  }));

  const ledgerRows = data.ledger.map((block) => {
    const binding = formatBlockBinding(block, snapshotByKey.get(block.issueKey));
    return {
      key: block.blockHash,
      cells: [
        { key: 'idx', content: <Lozenge appearance={binding.appearance}>#{block.index}</Lozenge> },
        { key: 'issue', content: <Text weight="semibold">{block.issueKey}</Text> },
        { key: 'signer', content: <Text>{block.signerName} ({block.signerRole})</Text> },
        {
          key: 'state',
          content: <Lozenge appearance={binding.appearance}>{binding.label}</Lozenge>,
        },
        { key: 'time', content: <Text>{block.signedAt.slice(0, 19).replace('T', ' ')}Z</Text> },
        { key: 'hash', content: <Text>{block.blockHash.slice(0, 18)}...</Text> },
      ],
    };
  });

  const hiddenEarlierBlocks = Math.max(0, data.ledger.length - 5);

  return (
    <Box padding="space.200">
      <Stack space="space.200">
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Stack space="space.050">
            <Inline space="space.100" alignBlock="center">
              <Heading as="h2">TraceVault Regulatory Command Center</Heading>
              <Lozenge appearance="new" isBold>v3.0</Lozenge>
              <Lozenge appearance="success">Runs on Atlassian</Lozenge>
            </Inline>
            <Text>
              Deterministic FDA 21 CFR Part 11 · ISO 13485 · DO-178C · SOX 404 Change-Control, Workflow Release Lock & Atlassian MCP Engine
            </Text>
          </Stack>
          <Inline space="space.100" shouldWrap>
            <Button appearance="primary" isDisabled={busy} onClick={() => void handleProvisionLiveJira()}>
              Provision Live Jira Tickets
            </Button>
            <Button appearance="warning" isDisabled={busy} onClick={() => void handleRunFdaDrill()}>
              Run 6-Vector FDA 483 Drill
            </Button>
            <Button appearance="subtle" isDisabled={busy} onClick={() => void handleVerifyChain()}>
              Verify SHA-256 Chain
            </Button>
            <Button appearance="subtle" isDisabled={busy} onClick={() => void handleSeedDemo(true)}>
              Reset Pack
            </Button>
          </Inline>
        </Inline>

        {statusMessage && (
          <SectionMessage appearance={statusMessage.appearance} title={statusMessage.title}>
            <Text>{statusMessage.body}</Text>
          </SectionMessage>
        )}

        <Inline space="space.150" shouldWrap>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>Tracked Changes</Text>
              <Heading as="h2">{data.summary.totalChanges}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>CLEARED</Text>
              <Heading as="h2">{data.summary.cleared}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>IN REVIEW</Text>
              <Heading as="h2">{data.summary.inReview}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>BLOCKED</Text>
              <Heading as="h2">{data.summary.blocked}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>Fleet Gate Health ({avgComplianceScore}%)</Text>
              <ProgressBar value={avgComplianceScore / 100} />
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>SHA-256 Ledger</Text>
              <Inline space="space.100" alignBlock="center">
                <Heading as="h2">{data.summary.ledgerBlocks}</Heading>
                <Lozenge appearance={data.summary.chainIntact ? 'success' : 'removed'} isBold>
                  {data.summary.chainIntact ? 'INTACT' : 'BREACH'}
                </Lozenge>
              </Inline>
            </Stack>
          </Box>
        </Inline>

        <Tabs id="tracevault-command-tabs">
          <TabList>
            <Tab>Release Readiness Matrix ({data.items.length})</Tab>
            <Tab>FDA 483 Stress Lab (6 Vectors)</Tab>
            <Tab>SHA-256 E-Signature Ledger ({data.ledger.length})</Tab>
            <Tab>Atlassian MCP &amp; skill.md Inspector (5 Tools)</Tab>
          </TabList>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                <Box xcss={chainCard}>
                  <Inline spread="space-between" alignBlock="center" shouldWrap>
                    <Stack space="space.050">
                      <Text weight="semibold">Specialized Industry Regulation Packs</Text>
                      <Text>
                        MedTech (FDA 21 CFR Part 11 / ISO 13485) · Aerospace (DO-178C DAL-A / AS9100D) · FinTech (SOX 404 / PCI-DSS 4.0)
                      </Text>
                    </Stack>
                    <ButtonGroup>
                      <Button
                        appearance={selectedPack === 'medtech' ? 'primary' : 'subtle'}
                        isDisabled={busy}
                        onClick={() => void handleSeedDemo(true, 'medtech')}
                      >
                        MedTech (FDA)
                      </Button>
                      <Button
                        appearance={selectedPack === 'aerospace' ? 'primary' : 'subtle'}
                        isDisabled={busy}
                        onClick={() => void handleSeedDemo(true, 'aerospace')}
                      >
                        Aerospace (DO-178C)
                      </Button>
                      <Button
                        appearance={selectedPack === 'fintech' ? 'primary' : 'subtle'}
                        isDisabled={busy}
                        onClick={() => void handleSeedDemo(true, 'fintech')}
                      >
                        FinTech (SOX/PCI)
                      </Button>
                    </ButtonGroup>
                  </Inline>
                </Box>

                <DynamicTable
                  emptyView={<Text>No regulated changes tracked yet. Click Reset Pack or Provision Live Jira Tickets above.</Text>}
                  head={{
                    cells: [
                      { key: 'key', content: 'Change Key' },
                      { key: 'summary', content: 'Summary' },
                      { key: 'class', content: 'Risk Class' },
                      { key: 'verdict', content: 'Verdict' },
                      { key: 'gates', content: 'Gates (G1–G6)' },
                      { key: 'blast', content: 'Blast Radius' },
                      { key: 'export', content: 'Actions' },
                    ],
                  }}
                  rows={changeRows}
                />

                {packetMarkdown && (
                  <Stack space="space.100">
                    <Heading as="h3">21 CFR Part 11 Auditor Evidence Packet</Heading>
                    <CodeBlock language="markdown" text={packetMarkdown} />
                  </Stack>
                )}
              </Stack>
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                <Box xcss={chainCard}>
                  <Inline spread="space-between" alignBlock="center" shouldWrap>
                    <Stack space="space.050">
                      <Text weight="semibold">Non-Destructive 6-Vector FDA 483 / ISO 13485 Adversarial Stress Drill</Text>
                      <Text>
                        Executes 6 live compliance bypass attacks entirely in memory (zero mutation to persisted KVS records): Author Self-Approval SoD, Stale-SOP Drift, RPN=180 FMEA Hazard, 1-Byte SHA-256 Tamper, Unauthorized Workflow Release Bypass, and 21 CFR 11.70 Post-Sign Snapshot Mutation.
                      </Text>
                    </Stack>
                    <Inline space="space.100">
                      <Button appearance="warning" isDisabled={busy} onClick={() => void handleRunFdaDrill()}>
                        Execute 6-Vector Drill Now
                      </Button>
                      <Button appearance="subtle" isDisabled={busy} onClick={() => void handleSimulateTamper()}>
                        Simulate 1-Byte Tamper
                      </Button>
                    </Inline>
                  </Inline>
                </Box>

                {drillReport ? (
                  <Stack space="space.150">
                    <Inline space="space.100" alignBlock="center">
                      <Heading as="h3">Adversarial Enforcement Proof</Heading>
                      <Lozenge appearance={drillReport.overallGrade === 'AUDIT-READY' ? 'success' : 'removed'} isBold>
                        {drillReport.overallGrade} ({drillReport.vectorsBlocked}/{drillReport.vectorsTested} BLOCKED)
                      </Lozenge>
                    </Inline>
                    <DynamicTable
                      emptyView={<Text>No drill results available.</Text>}
                      head={{
                        cells: [
                          { key: 'id', content: 'Vector' },
                          { key: 'name', content: 'Attack Scenario' },
                          { key: 'std', content: 'Regulation' },
                          { key: 'layer', content: 'Enforcement Layer' },
                          { key: 'res', content: 'Result' },
                          { key: 'ev', content: 'Deterministic Proof' },
                        ],
                      }}
                      rows={drillReport.vectors.map((v) => ({
                        key: v.id,
                        cells: [
                          { key: 'id', content: <Lozenge appearance="new">{v.id}</Lozenge> },
                          { key: 'name', content: <Text weight="semibold">{v.vectorName}</Text> },
                          { key: 'std', content: <Text>{v.regulationRef}</Text> },
                          { key: 'layer', content: <Text>{v.enforcementLayer}</Text> },
                          {
                            key: 'res',
                            content: (
                              <Lozenge appearance={v.caught ? 'success' : 'removed'} isBold>
                                {v.caught ? 'BLOCKED' : 'BREACH'}
                              </Lozenge>
                            ),
                          },
                          { key: 'ev', content: <Text>{v.evidence}</Text> },
                        ],
                      }))}
                    />
                  </Stack>
                ) : (
                  <SectionMessage appearance="information" title="Ready to Stress-Test Controls">
                    <Text>Click &quot;Execute 6-Vector Drill Now&quot; above to run all 6 adversarial FDA 483 bypass scenarios live in memory.</Text>
                  </SectionMessage>
                )}
              </Stack>
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                <Inline spread="space-between" alignBlock="center" shouldWrap>
                  <Text>
                    {data.chainVerification.reason} (Head: {data.chainVerification.headHash.slice(0, 24)}...)
                  </Text>
                  <Inline space="space.100">
                    <Button appearance="primary" isDisabled={busy} onClick={() => void handleVerifyChain()}>
                      Recompute Full SHA-256 Chain
                    </Button>
                    <Button appearance="subtle" isDisabled={busy} onClick={() => void handleSimulateTamper()}>
                      Inject 1-Byte Tamper Test
                    </Button>
                  </Inline>
                </Inline>

                <Inline space="space.100" alignBlock="center" shouldWrap>
                  <Box xcss={chainCard}>
                    <Stack space="space.050">
                      <Lozenge appearance="default">GENESIS</Lozenge>
                      <Text>000000000000...</Text>
                    </Stack>
                  </Box>
                  {hiddenEarlierBlocks > 0 && (
                    <Inline space="space.100" alignBlock="center">
                      <Text weight="bold">→</Text>
                      <Lozenge appearance="default">… (+{hiddenEarlierBlocks} earlier)</Lozenge>
                    </Inline>
                  )}
                  {data.ledger.slice(-5).map((blk, i, arr) => {
                    const binding = formatBlockBinding(blk, snapshotByKey.get(blk.issueKey));
                    return (
                      <Inline key={blk.blockHash} space="space.100" alignBlock="center">
                        <Text weight="bold">→</Text>
                        <Box xcss={chainCard}>
                          <Stack space="space.050">
                            <Inline space="space.050">
                              <Lozenge
                                appearance={
                                  binding.isBad
                                    ? 'removed'
                                    : i === arr.length - 1
                                      ? 'success'
                                      : 'inprogress'
                                }
                                isBold
                              >
                                #{blk.index} {blk.issueKey}
                              </Lozenge>
                              {binding.isBad && <Lozenge appearance="removed">{binding.label}</Lozenge>}
                              {!binding.isBad && i === arr.length - 1 && <Lozenge appearance="new">HEAD</Lozenge>}
                            </Inline>
                            <Text>prev: {blk.prevHash.slice(0, 10)}...</Text>
                            <Text weight="semibold">hash: {blk.blockHash.slice(0, 12)}...</Text>
                            <Text>snap: {blk.changeSnapshotHash.slice(0, 10)}...</Text>
                          </Stack>
                        </Box>
                      </Inline>
                    );
                  })}
                </Inline>

                <DynamicTable
                  emptyView={<Text>No electronic signature blocks recorded yet.</Text>}
                  head={{
                    cells: [
                      { key: 'idx', content: 'Block' },
                      { key: 'issue', content: 'Change Key' },
                      { key: 'signer', content: 'Signer & Role' },
                      { key: 'state', content: '21 CFR 11.70 Binding' },
                      { key: 'time', content: 'Timestamp (UTC)' },
                      { key: 'hash', content: 'SHA-256 Hash' },
                    ],
                  }}
                  rows={ledgerRows}
                />
              </Stack>
            </Box>
          </TabPanel>

          <TabPanel>
            <Box paddingBlockStart="space.200">
              <Stack space="space.200">
                <Box xcss={chainCard}>
                  <Stack space="space.150">
                    <Inline spread="space-between" alignBlock="center" shouldWrap>
                      <Stack space="space.050">
                        <Inline space="space.100" alignBlock="center">
                          <Heading as="h3">Atlassian MCP (rovo:mcp) Live Tool Inspector</Heading>
                          <Lozenge appearance="new">tracevault-mcp-server</Lozenge>
                          <Lozenge appearance="success">tag: trcvault</Lozenge>
                        </Inline>
                        <Text>
                          Invoke the exact deterministic Forge action handlers exposed over Atlassian MCP to Claude Code, Cursor, and Rovo Studio.
                        </Text>
                      </Stack>
                      <Box>
                        <Select
                          inputId="mcp-issue-select"
                          options={mcpIssueOptions}
                          value={mcpIssueOptions.find((o) => o.value === mcpIssueKey)}
                          onChange={(opt) => {
                            if (opt && 'value' in opt) setMcpIssueKey(String(opt.value));
                          }}
                        />
                      </Box>
                    </Inline>

                    <DynamicTable
                      emptyView={<Text>No MCP tools configured.</Text>}
                      head={{
                        cells: [
                          { key: 'tool', content: 'MCP Tool (rovo:mcp)' },
                          { key: 'verb', content: 'Verb' },
                          { key: 'desc', content: 'Deterministic Capability' },
                          { key: 'run', content: 'Live Test' },
                        ],
                      }}
                      rows={MCP_TOOLS.map((t) => ({
                        key: t.id,
                        cells: [
                          { key: 'tool', content: <Text weight="semibold">{t.label}</Text> },
                          { key: 'verb', content: <Lozenge appearance="inprogress">GET</Lozenge> },
                          { key: 'desc', content: <Text>{t.desc}</Text> },
                          {
                            key: 'run',
                            content: (
                              <Button
                                appearance="primary"
                                isDisabled={busy}
                                onClick={() => void handleRunMcpTool(t.id)}
                              >
                                Invoke Live
                              </Button>
                            ),
                          },
                        ],
                      }))}
                    />
                  </Stack>
                </Box>

                {mcpPreview && mcpPreview.ok && (
                  <Stack space="space.100">
                    <Inline space="space.100" alignBlock="center">
                      <Heading as="h4">
                        Live MCP JSON Response — {mcpPreview.toolName}
                        {mcpPreview.issueKey ? ` (${mcpPreview.issueKey})` : ' (Full Vault)'}
                      </Heading>
                      <Lozenge appearance="success">{mcpPreview.latencyMs}ms</Lozenge>
                    </Inline>
                    <CodeBlock
                      language="json"
                      text={JSON.stringify(mcpPreview.output, null, 2)}
                    />
                  </Stack>
                )}

                <Stack space="space.100">
                  <Heading as="h4">Open-Source Agent Skill Descriptor (skill.md)</Heading>
                  <CodeBlock language="yaml" text={SKILL_MD_SNIPPET} />
                </Stack>
              </Stack>
            </Box>
          </TabPanel>
        </Tabs>
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <CommandCenterApp />
  </React.StrictMode>
);
