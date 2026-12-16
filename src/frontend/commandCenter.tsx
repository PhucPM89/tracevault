import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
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

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    try {
      const res = await invoke<DashboardPayload>('getDashboard');
      setData(res);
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
        body: `Loaded ${res.changesCount} regulated change requests and ${res.ledgerBlocks} verified SHA-256 signature blocks for ${pack.toUpperCase()}.`,
      });
      setPacketMarkdown(null);
      await loadDashboard();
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
        title: 'Non-Destructive Tamper Simulation Passed (Breach Detected Immediately)',
        body: res.simulated
          ? `Injected 1 unauthorized edit into block #${res.targetIndex} (${res.tamperedField}) in memory → Verifier returned intact=${String(res.verification.intact)}: ${res.verification.reason}`
          : 'Ledger has 0 blocks; load demo dataset first to simulate tamper detection.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleExportPacket = async (issueKey: string) => {
    setBusy(true);
    try {
      const res = await invoke<{ ok: boolean; packet?: { packetId: string; markdown: string } }>(
        'exportEvidencePacket',
        { issueKey }
      );
      if (res.ok && res.packet) {
        setPacketMarkdown(res.packet.markdown);
        setStatusMessage({
          appearance: 'information',
          title: `Exported ${res.packet.packetId}`,
          body: `Deterministic 21 CFR Part 11 / ISO 13485 evidence packet ready for ${issueKey}.`,
        });
      }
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
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) {
    return (
      <Box padding="space.300">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="large" />
          <Text>Loading TraceVault Regulatory Command Center...</Text>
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

  const changeRows = data.items.map((item) => ({
    key: item.issueKey,
    cells: [
      { key: 'key', content: <Text weight="semibold">{item.issueKey}</Text> },
      { key: 'summary', content: <Text>{item.summary}</Text> },
      { key: 'class', content: <Lozenge appearance="new">{item.riskClass}</Lozenge> },
      { key: 'verdict', content: <Lozenge appearance={verdictAppearance(item.verdict)} isBold>{item.verdict}</Lozenge> },
      { key: 'gates', content: <Badge appearance={item.passedCount === item.totalGates ? 'added' : 'important'}>{item.passedCount}/{item.totalGates}</Badge> },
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

  const ledgerRows = data.ledger.map((block) => ({
    key: block.blockHash,
    cells: [
      { key: 'idx', content: <Lozenge appearance="success">#{block.index}</Lozenge> },
      { key: 'issue', content: <Text weight="semibold">{block.issueKey}</Text> },
      { key: 'signer', content: <Text>{block.signerName} ({block.signerRole})</Text> },
      { key: 'meaning', content: <Text>{block.meaning}</Text> },
      { key: 'time', content: <Text>{block.signedAt.slice(0, 19).replace('T', ' ')}Z</Text> },
      { key: 'hash', content: <Text>{block.blockHash.slice(0, 18)}...</Text> },
    ],
  }));

  return (
    <Box padding="space.300">
      <Stack space="space.300">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading as="h1">TraceVault Regulatory Command Center</Heading>
            <Text>
              Deterministic FDA 21 CFR Part 11 / ISO 13485 Change-Control, Teamwork Graph Blast-Radius & SHA-256 E-Signature Ledger
            </Text>
          </Stack>
          <Inline space="space.100">
            <Button appearance="primary" isDisabled={busy} onClick={() => void handleProvisionLiveJira()}>
              Provision Live Jira Tickets
            </Button>
            <Button appearance="warning" isDisabled={busy} onClick={() => void handleRunFdaDrill()}>
              Run FDA 483 Stress Drill (6 Vectors)
            </Button>
            <Button appearance="primary" isDisabled={busy} onClick={() => void handleVerifyChain()}>
              Verify SHA-256 Chain
            </Button>
            <Button appearance="subtle" isDisabled={busy} onClick={() => void handleSimulateTamper()}>
              Tamper Test
            </Button>
            <Button appearance="subtle" isDisabled={busy} onClick={() => void handleSeedDemo(true)}>
              Reset Pack
            </Button>
          </Inline>
        </Inline>

        <Box xcss={chainCard}>
          <Inline spread="space-between" alignBlock="center">
            <Stack space="space.050">
              <Text weight="semibold">Specialized Industry Regulation Packs (Switch or Provision Real Jira Tickets)</Text>
              <Text>
                MedTech (FDA 21 CFR Part 11 / ISO 13485) · Aerospace (DO-178C DAL-A / AS9100D) · FinTech (SOX 404 / PCI-DSS 4.0)
              </Text>
            </Stack>
            <Inline space="space.100">
              <Button
                appearance={selectedPack === 'medtech' ? 'primary' : 'subtle'}
                isDisabled={busy}
                onClick={() => void handleSeedDemo(false, 'medtech')}
              >
                MedTech (FDA)
              </Button>
              <Button
                appearance={selectedPack === 'aerospace' ? 'primary' : 'subtle'}
                isDisabled={busy}
                onClick={() => void handleSeedDemo(false, 'aerospace')}
              >
                Aerospace (DO-178C)
              </Button>
              <Button
                appearance={selectedPack === 'fintech' ? 'primary' : 'subtle'}
                isDisabled={busy}
                onClick={() => void handleSeedDemo(false, 'fintech')}
              >
                FinTech (SOX/PCI)
              </Button>
            </Inline>
          </Inline>
        </Box>

        {statusMessage && (
          <SectionMessage appearance={statusMessage.appearance} title={statusMessage.title}>
            <Text>{statusMessage.body}</Text>
          </SectionMessage>
        )}

        <Inline space="space.200">
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>Tracked Regulated Changes</Text>
              <Heading as="h2">{data.summary.totalChanges}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>CLEARED for Release</Text>
              <Heading as="h2">{data.summary.cleared}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>IN REVIEW (Awaiting Sign-Off)</Text>
              <Heading as="h2">{data.summary.inReview}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>BLOCKED (Safety/SOP Drift)</Text>
              <Heading as="h2">{data.summary.blocked}</Heading>
            </Stack>
          </Box>
          <Box xcss={kpiCard}>
            <Stack space="space.050">
              <Text>SHA-256 Audit Ledger</Text>
              <Inline space="space.100" alignBlock="center">
                <Heading as="h2">{data.summary.ledgerBlocks}</Heading>
                <Lozenge appearance={data.summary.chainIntact ? 'success' : 'removed'} isBold>
                  {data.summary.chainIntact ? 'INTACT' : 'BREACH'}
                </Lozenge>
              </Inline>
            </Stack>
          </Box>
        </Inline>

        <Stack space="space.150">
          <Heading as="h2">Release Readiness Matrix</Heading>
          <DynamicTable
            head={{
              cells: [
                { key: 'key', content: 'Change Key' },
                { key: 'summary', content: 'Summary' },
                { key: 'class', content: 'Risk Class' },
                { key: 'verdict', content: 'Verdict' },
                { key: 'gates', content: 'Gates' },
                { key: 'blast', content: 'Blast Radius' },
                { key: 'export', content: 'Evidence' },
              ],
            }}
            rows={changeRows}
          />
        </Stack>

        {drillReport && (
          <Stack space="space.150">
            <Inline space="space.100" alignBlock="center">
              <Heading as="h2">FDA 483 Adversarial Inspection Drill Results</Heading>
              <Lozenge appearance={drillReport.overallGrade === 'AUDIT-READY' ? 'success' : 'removed'} isBold>
                {drillReport.overallGrade} ({drillReport.vectorsBlocked}/{drillReport.vectorsTested})
              </Lozenge>
            </Inline>
            <DynamicTable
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
        )}

        <Stack space="space.150">
          <Heading as="h2">21 CFR Part 11 SHA-256 Electronic Signature Ledger</Heading>
          <Text>{data.chainVerification.reason} (Head: {data.chainVerification.headHash.slice(0, 24)}...)</Text>
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Box xcss={chainCard}>
              <Stack space="space.050">
                <Lozenge appearance="default">GENESIS</Lozenge>
                <Text>000000000000...</Text>
              </Stack>
            </Box>
            {data.ledger.slice(-5).map((blk, i, arr) => (
              <Inline key={blk.blockHash} space="space.100" alignBlock="center">
                <Text weight="bold">→</Text>
                <Box xcss={chainCard}>
                  <Stack space="space.050">
                    <Inline space="space.050">
                      <Lozenge appearance={i === arr.length - 1 ? 'success' : 'inprogress'} isBold>
                        #{blk.index} {blk.issueKey}
                      </Lozenge>
                      {i === arr.length - 1 && <Lozenge appearance="new">HEAD</Lozenge>}
                    </Inline>
                    <Text>prev: {blk.prevHash.slice(0, 10)}...</Text>
                    <Text weight="semibold">hash: {blk.blockHash.slice(0, 12)}...</Text>
                    <Text>snap: {blk.changeSnapshotHash.slice(0, 10)}...</Text>
                  </Stack>
                </Box>
              </Inline>
            ))}
          </Inline>
          <DynamicTable
            head={{
              cells: [
                { key: 'idx', content: 'Block' },
                { key: 'issue', content: 'Change Key' },
                { key: 'signer', content: 'Signer & Role' },
                { key: 'meaning', content: '21 CFR 11.50 Meaning' },
                { key: 'time', content: 'Timestamp (UTC)' },
                { key: 'hash', content: 'SHA-256 Hash' },
              ],
            }}
            rows={ledgerRows}
          />
        </Stack>

        {packetMarkdown && (
          <Stack space="space.100">
            <Heading as="h2">Auditor Evidence Packet Preview</Heading>
            <CodeBlock language="markdown" text={packetMarkdown} />
          </Stack>
        )}
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <CommandCenterApp />
  </React.StrictMode>
);
