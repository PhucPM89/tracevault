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
  Textfield,
  useProductContext,
  xcss,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import type {
  BlastRadiusReport,
  ChainVerificationResult,
  ChangeRecord,
  ComplianceReport,
  ESignatureBlock,
  SignerRole,
  SignoffPlan,
} from '../core/types';

interface IssueCompliancePayload {
  change: ChangeRecord;
  compliance: ComplianceReport;
  blastRadius: BlastRadiusReport;
  signoffPlan: SignoffPlan;
  chainVerification: ChainVerificationResult;
  issueSignatures: ESignatureBlock[];
  availableDemoKeys: string[];
  currentUserAccountId: string;
}

const cardStyle = xcss({
  backgroundColor: 'elevation.surface.raised',
  padding: 'space.200',
  borderRadius: 'radius.medium',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
});

const verdictAppearance = (verdict: ComplianceReport['verdict']) => {
  if (verdict === 'CLEARED') return 'success' as const;
  if (verdict === 'IN_REVIEW') return 'inprogress' as const;
  return 'removed' as const;
};

const blastAppearance = (tier: BlastRadiusReport['tier']) => {
  if (tier === 'CRITICAL') return 'removed' as const;
  if (tier === 'HIGH') return 'moved' as const;
  if (tier === 'MODERATE') return 'inprogress' as const;
  return 'success' as const;
};

const ROLE_OPTIONS: Array<{ label: string; value: SignerRole }> = [
  { label: 'QA Lead (Independent)', value: 'QA_LEAD' },
  { label: 'Regulatory Affairs (Independent)', value: 'REGULATORY_AFFAIRS' },
  { label: 'Clinical Safety Officer', value: 'CLINICAL_SAFETY' },
  { label: 'Security Officer', value: 'SECURITY_OFFICER' },
  { label: 'Author (Test SoD Guard)', value: 'AUTHOR' },
];

const IssuePanelApp = () => {
  const context = useProductContext();
  const [selectedKey, setSelectedKey] = useState<string | undefined>(undefined);
  const [data, setData] = useState<IssueCompliancePayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [banner, setBanner] = useState<{
    appearance: 'information' | 'success' | 'error' | 'warning';
    title: string;
    body: string;
  } | null>(null);

  const [signerName, setSignerName] = useState<string>('Marcus Vance');
  const [signerRole, setSignerRole] = useState<SignerRole>('QA_LEAD');
  const [rationale, setRationale] = useState<string>(
    'Verified all regulatory evidence, SOP revision alignment, and FMEA residual risk.'
  );
  const [mitigationInput, setMitigationInput] = useState<string>(
    'Verified independent hardware clamp + automated regression test suite'
  );
  const [packetMarkdown, setPacketMarkdown] = useState<string | null>(null);
  const [newSopTitle, setNewSopTitle] = useState<string>('');
  const [newSopUrl, setNewSopUrl] = useState<string>('');
  const [sopFormKey, setSopFormKey] = useState<number>(0);
  const [newHazard, setNewHazard] = useState<string>('');
  const [newSeverity, setNewSeverity] = useState<string>('8');
  const [newOccurrence, setNewOccurrence] = useState<string>('5');
  const [newDetection, setNewDetection] = useState<string>('4');
  const [fmeaFormKey, setFmeaFormKey] = useState<number>(0);

  const loadCompliance = useCallback(async (overrideKey?: string) => {
    setLoading(true);
    try {
      const result = await invoke<IssueCompliancePayload>('getIssueCompliance', {
        issueKey: overrideKey ?? selectedKey,
      });
      setData(result);
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: 'Failed to evaluate TraceVault gates',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setLoading(false);
    }
  }, [selectedKey]);

  useEffect(() => {
    void loadCompliance(selectedKey);
  }, [loadCompliance, selectedKey, context]);

  const runAction = async (
    actionKey: string,
    resolverName: string,
    payload: Record<string, unknown>,
    successMsg: string | ((res: Record<string, unknown>) => string)
  ): Promise<boolean> => {
    setBusyAction(actionKey);
    setBanner(null);
    try {
      const res = await invoke<{ ok?: boolean; error?: string; [k: string]: unknown }>(resolverName, {
        issueKey: data?.change.issueKey,
        ...payload,
      });
      if (res && res.ok === false) {
        setBanner({
          appearance: 'error',
          title: 'Regulatory Guard Triggered',
          body: res.error ?? 'Action rejected by deterministic policy engine.',
        });
        return false;
      } else {
        setBanner({
          appearance: 'success',
          title: 'TraceVault Updated',
          body: typeof successMsg === 'function' ? successMsg(res ?? {}) : successMsg,
        });
        await loadCompliance(data?.change.issueKey);
        return true;
      }
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: 'Action Error',
        body: err instanceof Error ? err.message : String(err),
      });
      return false;
    } finally {
      setBusyAction(null);
    }
  };

  const handleSign = async (testSelfApproval = false) => {
    if (!data) return;
    const isSelf = testSelfApproval || signerRole === 'AUTHOR';
    // When testing Author Self-Approval (button OR AUTHOR role), ALWAYS submit authorId/AUTHOR
    // so backend Separation-of-Duties / Identity guard deterministically blocks it.
    const effectiveSignerId = isSelf
      ? data.change.authorId
      : !data.change.isDemoRecord
        ? data.currentUserAccountId
        : `usr-${signerRole.toLowerCase()}-${signerName.toLowerCase().replace(/[^a-z0-9]/g, '')}`;
    const effectiveSignerName = isSelf ? data.change.authorName : signerName;
    const effectiveRole: SignerRole = testSelfApproval ? 'AUTHOR' : signerRole;

    await runAction(
      'sign',
      'signChange',
      {
        signerId: effectiveSignerId,
        signerName: effectiveSignerName,
        signerRole: effectiveRole,
        meaning: `${effectiveRole} Release Sign-Off (21 CFR Part 11.50)`,
        decision: 'APPROVED',
        rationale,
      },
      (res) => {
        const recordedName =
          (res.block as { signerName?: string } | undefined)?.signerName ?? effectiveSignerName;
        return `Appended SHA-256 electronic signature block by ${recordedName} (${effectiveRole}).`;
      }
    );
  };

  const handleTestWorkflowLock = async () => {
    if (!data) return;
    setBusyAction('workflow-lock');
    try {
      const res = await invoke<{
        issueKey: string;
        transitionName: string;
        result: boolean;
        errorMessage?: string;
      }>('testWorkflowLock', {
        issueKey: data.change.issueKey,
        transitionName: 'Release to Production',
        toStatusName: 'Done',
      });
      setBanner({
        appearance: res.result ? 'success' : 'error',
        title: res.result
          ? `Jira Workflow Validator ALLOWED Release (${res.issueKey})`
          : `Jira Workflow Validator HARD-BLOCKED Release (${res.issueKey})`,
        body: res.result
          ? 'All 6 FDA 21 CFR Part 11 gates & SHA-256 signatures passed. Transition to Done / Released is unlocked.'
          : res.errorMessage ?? 'Release transition blocked by TraceVault Release Lock.',
      });
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: 'Workflow Validator Test Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddSop = async () => {
    if (!data) return;
    const ok = await runAction(
      'add-sop',
      'linkConfluenceSop',
      { title: newSopTitle, url: newSopUrl },
      `Linked Confluence SOP "${newSopTitle.trim()}" — Gate G2 Stale-SOP Drift & 21 CFR 11.70 snapshot updated.`
    );
    if (ok) {
      setNewSopTitle('');
      setNewSopUrl('');
      setSopFormKey((k) => k + 1);
    }
  };

  const handleAddHazard = async () => {
    if (!data) return;
    const s = Number(newSeverity);
    const o = Number(newOccurrence);
    const d = Number(newDetection);
    const ok = await runAction(
      'add-hazard',
      'addFmeaHazard',
      { hazard: newHazard, severity: s, occurrence: o, detection: d },
      `Logged ISO 14971 FMEA Hazard (RPN ${s * o * d}) — Gate G3 & 21 CFR 11.70 snapshot recalculated.`
    );
    if (ok) {
      setNewHazard('');
      setFmeaFormKey((k) => k + 1);
    }
  };

  const handleExportPacket = async () => {
    if (!data) return;
    setBusyAction('export');
    try {
      const res = await invoke<{
        ok: boolean;
        error?: string;
        packet?: { markdown: string; packetId: string };
      }>('exportEvidencePacket', { issueKey: data.change.issueKey });
      if (res.ok && res.packet) {
        setPacketMarkdown(res.packet.markdown);
        setBanner({
          appearance: 'information',
          title: `Generated ${res.packet.packetId}`,
          body: 'Inspection-ready FDA 21 CFR Part 11 evidence packet compiled below.',
        });
      } else {
        setBanner({
          appearance: 'error',
          title: 'Evidence Packet Export Failed',
          body: res.error ?? 'Unable to compile auditor evidence packet.',
        });
      }
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: 'Evidence Packet Export Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !data) {
    return (
      <Box padding="space.200">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="medium" />
          <Text>Evaluating deterministic FDA 21 CFR Part 11 gates & Teamwork Graph...</Text>
        </Inline>
      </Box>
    );
  }

  if (!data) {
    return (
      <SectionMessage appearance="warning" title="No Change Record Loaded">
        <Text>Unable to load TraceVault compliance state for this issue.</Text>
      </SectionMessage>
    );
  }

  const { change, compliance, blastRadius, signoffPlan, issueSignatures, chainVerification } = data;

  const gateRows = compliance.gates.map((gate) => ({
    key: gate.gateId,
    cells: [
      { key: 'id', content: <Lozenge appearance={gate.status === 'PASS' ? 'success' : 'removed'}>{gate.gateId}</Lozenge> },
      { key: 'name', content: <Text weight="semibold">{gate.name}</Text> },
      { key: 'std', content: <Text>{gate.regulationRef}</Text> },
      { key: 'status', content: <Lozenge appearance={gate.status === 'PASS' ? 'success' : 'removed'}>{gate.status}</Lozenge> },
      { key: 'summary', content: <Text>{gate.summary}</Text> },
    ],
  }));

  const sopRows = change.sops.map((sop) => {
    const sopTs = Date.parse(sop.lastReviewedAt);
    const chTs = Date.parse(change.lastModifiedAt);
    const isFresh = !Number.isNaN(sopTs) && !Number.isNaN(chTs) && sopTs >= chTs;
    return {
      key: sop.id,
      cells: [
        { key: 'title', content: <Text weight="semibold">{sop.title} (v{sop.version})</Text> },
        { key: 'reviewed', content: <Text>{sop.lastReviewedAt.slice(0, 16).replace('T', ' ')} UTC</Text> },
        {
          key: 'drift',
          content: (
            <Lozenge appearance={isFresh ? 'success' : 'removed'}>
              {isFresh ? 'CURRENT' : 'STALE DRIFT'}
            </Lozenge>
          ),
        },
        {
          key: 'action',
          content: isFresh ? (
            <Text>Aligned</Text>
          ) : (
            <Button
              appearance="primary"
              isDisabled={busyAction !== null}
              onClick={() =>
                void runAction(
                  `sop-${sop.id}`,
                  'markSopReviewed',
                  { sopId: sop.id },
                  `Marked ${sop.title} reviewed and aligned with latest change revision.`
                )
              }
            >
              Mark SOP Reviewed
            </Button>
          ),
        },
      ],
    };
  });

  const fmeaRows = change.fmeaRisks.map((risk) => {
    const rpn = risk.severity * risk.occurrence * risk.detection;
    const isBlocker = rpn >= 100 && (!risk.mitigated || !risk.mitigationControl.trim());
    return {
      key: risk.id,
      cells: [
        { key: 'id', content: <Text weight="semibold">{risk.id}: {risk.hazard}</Text> },
        {
          key: 'rpn',
          content: (
            <Lozenge appearance={rpn >= 100 ? (risk.mitigated ? 'moved' : 'removed') : 'success'}>
              RPN {rpn} ({risk.severity}×{risk.occurrence}×{risk.detection})
            </Lozenge>
          ),
        },
        {
          key: 'control',
          content: <Text>{risk.mitigationControl || 'No verified engineering control yet'}</Text>,
        },
        {
          key: 'act',
          content: isBlocker ? (
            <Button
              appearance="warning"
              isDisabled={busyAction !== null}
              onClick={() =>
                void runAction(
                  `risk-${risk.id}`,
                  'mitigateRisk',
                  {
                    riskId: risk.id,
                    mitigationControl: mitigationInput.trim(),
                  },
                  `Recorded verified engineering mitigation for ${risk.id}.`
                )
              }
            >
              Verify Mitigation
            </Button>
          ) : risk.mitigated ? (
            <Lozenge appearance="success">MITIGATED</Lozenge>
          ) : (
            <Lozenge appearance="default">ACCEPTABLE (&lt;100)</Lozenge>
          ),
        },
      ],
    };
  });

  const stakeholderRows = change.stakeholders.map((s) => ({
    key: s.accountId,
    cells: [
      { key: 'name', content: <Text weight="semibold">{s.displayName}</Text> },
      { key: 'team', content: <Text>{s.team}</Text> },
      { key: 'hop', content: <Badge appearance="primary">{s.hopDistance}-hop</Badge> },
      { key: 'rel', content: <Text>{s.relationship}</Text> },
      {
        key: 'ack',
        content: s.acknowledgedAt ? (
          <Lozenge appearance="success">ACKNOWLEDGED</Lozenge>
        ) : (
          <Button
            appearance="subtle"
            isDisabled={busyAction !== null}
            onClick={() =>
              void runAction(
                `ack-${s.accountId}`,
                'acknowledgeOwner',
                { accountId: s.accountId },
                `Recorded impact acknowledgment from ${s.displayName}.`
              )
            }
          >
            Acknowledge Impact
          </Button>
        ),
      },
    ],
  }));

  return (
    <Stack space="space.200">
      <Box xcss={cardStyle}>
        <Stack space="space.150">
          <Inline spread="space-between" alignBlock="center">
            <Inline space="space.100" alignBlock="center">
              <Heading as="h3">TraceVault — {change.issueKey}</Heading>
              <Lozenge appearance={verdictAppearance(compliance.verdict)} isBold>
                {compliance.verdict}
              </Lozenge>
              <Lozenge appearance="new">{change.riskClass}</Lozenge>
              <Lozenge appearance={blastAppearance(blastRadius.tier)}>
                BLAST {blastRadius.tier} ({blastRadius.blastScore}/100)
              </Lozenge>
            </Inline>
            <Box>
              <Select
                inputId="issue-switcher"
                options={data.availableDemoKeys.map((k) => ({ label: k, value: k }))}
                value={{ label: change.issueKey, value: change.issueKey }}
                onChange={(opt) => {
                  if (opt && 'value' in opt) setSelectedKey(String(opt.value));
                }}
              />
            </Box>
          </Inline>

          <Text>{change.summary}</Text>
          <ProgressBar value={compliance.complianceScore / 100} />

          <Inline space="space.200" alignBlock="center">
            <Text>
              Gates Passed: <Badge appearance="added">{compliance.passedCount}/{compliance.gates.length}</Badge>
            </Text>
            <Text>
              Independent Signers: <Badge>{compliance.validIndependentSigners}/{compliance.requiredIndependentSigners}</Badge>
            </Text>
            <Text>
              SHA-256 Chain: <Lozenge appearance={chainVerification.intact ? 'success' : 'removed'}>{chainVerification.intact ? 'INTACT' : 'BROKEN'}</Lozenge>
            </Text>
            <Text>
              Snapshot: <Lozenge appearance={compliance.staleSignatureCount > 0 ? 'removed' : 'default'}>{compliance.currentSnapshotHash.slice(0, 10)}...</Lozenge>
            </Text>
            <Text>
              Graph Source: <Lozenge appearance="default">{blastRadius.graphSource}</Lozenge>
            </Text>
            <Button
              appearance={compliance.verdict === 'CLEARED' ? 'primary' : 'warning'}
              isDisabled={busyAction !== null}
              onClick={() => void handleTestWorkflowLock()}
            >
              Test Release Lock (Workflow Validator)
            </Button>
          </Inline>
          {compliance.staleSignatureCount > 0 && (
            <SectionMessage appearance="error" title="21 CFR Part 11.70 Snapshot Drift — Prior Signatures Invalidated">
              <Text>
                {compliance.staleSignatureCount} prior electronic signature(s) were cryptographically bound to an earlier revision hash and have been automatically revoked. Re-sign the current revision ({compliance.currentSnapshotHash.slice(0, 12)}...) to unlock release.
              </Text>
            </SectionMessage>
          )}
        </Stack>
      </Box>

      {banner && (
        <SectionMessage appearance={banner.appearance} title={banner.title}>
          <Text>{banner.body}</Text>
        </SectionMessage>
      )}

      <Tabs id="tracevault-issue-tabs">
        <TabList>
          <Tab>Regulatory Gates (G1–G6)</Tab>
          <Tab>SOPs, FMEA & QA</Tab>
          <Tab>Blast Radius & Graph ({change.stakeholders.length})</Tab>
          <Tab>21 CFR Part 11 E-Sign ({issueSignatures.length})</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <DynamicTable
                head={{
                  cells: [
                    { key: 'id', content: 'Gate' },
                    { key: 'name', content: 'Control' },
                    { key: 'std', content: 'Standard' },
                    { key: 'status', content: 'Status' },
                    { key: 'summary', content: 'Deterministic Evaluation' },
                  ],
                }}
                rows={gateRows}
              />
              {signoffPlan.steps.length > 0 && (
                <SectionMessage appearance="warning" title={`Remediation Plan (${signoffPlan.steps.length} step(s) to CLEARED)`}>
                  <Stack space="space.050">
                    {signoffPlan.steps.map((step) => (
                      <Text key={`${step.gateId}-${step.priority}`}>
                        {step.priority}. [{step.gateId} / {step.ownerRole}] {step.action}
                      </Text>
                    ))}
                  </Stack>
                </SectionMessage>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.200">
              <Heading as="h4">Linked Confluence SOPs (G2 Stale-SOP Drift)</Heading>
              <DynamicTable
                emptyView={<Text>No Confluence SOPs linked yet. Link one below to activate Gate G2 tracking.</Text>}
                head={{
                  cells: [
                    { key: 'title', content: 'Confluence SOP' },
                    { key: 'reviewed', content: 'Last Reviewed' },
                    { key: 'drift', content: 'Drift Status' },
                    { key: 'action', content: 'Action' },
                  ],
                }}
                rows={sopRows}
              />
              <Box xcss={cardStyle}>
                <Stack space="space.100">
                  <Text weight="semibold">+ Link Confluence SOP (Activates Live G2 Drift & 21 CFR 11.70 Re-Hash)</Text>
                  <Inline key={`sop-form-${sopFormKey}`} space="space.100" shouldWrap>
                    <Box>
                      <Textfield
                        name="newSopTitle"
                        defaultValue=""
                        onChange={(e) => setNewSopTitle(e.target.value)}
                        placeholder="SOP Title (e.g., SOP-209 Sterilization Check)"
                      />
                    </Box>
                    <Box>
                      <Textfield
                        name="newSopUrl"
                        defaultValue=""
                        onChange={(e) => setNewSopUrl(e.target.value)}
                        placeholder="Confluence URL (optional https://...)"
                      />
                    </Box>
                    <Button
                      appearance="primary"
                      isDisabled={busyAction !== null || newSopTitle.trim().length < 3}
                      onClick={() => void handleAddSop()}
                    >
                      Link SOP
                    </Button>
                  </Inline>
                </Stack>
              </Box>

              <Heading as="h4">ISO 14971 FMEA Hazard Matrix (G3 RPN ≥ 100 Gate)</Heading>
              <Textfield
                name="mitigationInput"
                defaultValue={mitigationInput}
                onChange={(e) => setMitigationInput(e.target.value)}
                placeholder="Engineering Mitigation Control used when clicking Verify Mitigation (>= 8 chars)"
              />
              <DynamicTable
                emptyView={<Text>No FMEA hazards recorded yet. Log one below for Class II/III compliance.</Text>}
                head={{
                  cells: [
                    { key: 'id', content: 'Hazard' },
                    { key: 'rpn', content: 'RPN (S×O×D)' },
                    { key: 'control', content: 'Mitigation Control' },
                    { key: 'act', content: 'Status' },
                  ],
                }}
                rows={fmeaRows}
              />
              <Box xcss={cardStyle}>
                <Stack space="space.100">
                  <Text weight="semibold">+ Log New ISO 14971 FMEA Hazard (Live RPN = S×O×D ≥ 100 Blocks Release)</Text>
                  <Inline key={`fmea-form-${fmeaFormKey}`} space="space.100" shouldWrap>
                    <Box>
                      <Textfield
                        name="newHazard"
                        defaultValue=""
                        onChange={(e) => setNewHazard(e.target.value)}
                        placeholder="Hazard description (e.g., Telemetry timeout under load)"
                      />
                    </Box>
                    <Box>
                      <Textfield
                        name="newSeverity"
                        defaultValue={newSeverity}
                        onChange={(e) => setNewSeverity(e.target.value)}
                        placeholder="S (1-10)"
                      />
                    </Box>
                    <Box>
                      <Textfield
                        name="newOccurrence"
                        defaultValue={newOccurrence}
                        onChange={(e) => setNewOccurrence(e.target.value)}
                        placeholder="O (1-10)"
                      />
                    </Box>
                    <Box>
                      <Textfield
                        name="newDetection"
                        defaultValue={newDetection}
                        onChange={(e) => setNewDetection(e.target.value)}
                        placeholder="D (1-10)"
                      />
                    </Box>
                    <Button
                      appearance="warning"
                      isDisabled={busyAction !== null || newHazard.trim().length < 4}
                      onClick={() => void handleAddHazard()}
                    >
                      Add FMEA Hazard
                    </Button>
                  </Inline>
                </Stack>
              </Box>

              <Heading as="h4">QA Verification Artifacts (G4)</Heading>
              {change.qaEvidence.length === 0 ? (
                <Text>No QA verification artifacts linked yet (Gate G4 requires at least one Verified/Done test artifact).</Text>
              ) : (
                <Stack space="space.100">
                  {change.qaEvidence.map((qa) => (
                    <Inline key={qa.id} spread="space-between" alignBlock="center">
                      <Text>
                        {qa.id} — {qa.title} ({qa.artifactType})
                      </Text>
                      {qa.status === 'Verified' || qa.status === 'Done' ? (
                        <Lozenge appearance="success">{qa.status}</Lozenge>
                      ) : (
                        <Button
                          appearance="primary"
                          isDisabled={busyAction !== null}
                          onClick={() =>
                            void runAction(
                              `qa-${qa.id}`,
                              'verifyQa',
                              { qaId: qa.id },
                              `Verified QA artifact ${qa.id}.`
                            )
                          }
                        >
                          Mark QA Verified
                        </Button>
                      )}
                    </Inline>
                  ))}
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <SectionMessage appearance="information" title={`Blast Radius: ${blastRadius.tier} (${blastRadius.blastScore}/100)`}>
                <Text>{blastRadius.impactSummary}</Text>
              </SectionMessage>

              <Box xcss={cardStyle}>
                <Stack space="space.100">
                  <Text weight="semibold">Multi-Hop Teamwork Graph Dependency Topology (Hop 0 → Hop 1 → Hop 2–3)</Text>
                  <Inline space="space.150" alignBlock="center" shouldWrap>
                    <Box xcss={cardStyle}>
                      <Stack space="space.050">
                        <Lozenge appearance="new" isBold>HOP 0 · CHANGE</Lozenge>
                        <Text weight="semibold">{change.issueKey}</Text>
                        <Lozenge appearance={verdictAppearance(compliance.verdict)}>{compliance.verdict}</Lozenge>
                      </Stack>
                    </Box>
                    <Text weight="bold">→</Text>
                    <Box xcss={cardStyle}>
                      <Stack space="space.050">
                        <Lozenge appearance="inprogress" isBold>HOP 1 · SOPs & RISKS</Lozenge>
                        <Text>{change.sops.length} SOP(s) · {blastRadius.staleSops} stale</Text>
                        <Text>{blastRadius.highRpnHazards} high-RPN hazard(s)</Text>
                      </Stack>
                    </Box>
                    <Text weight="bold">→</Text>
                    <Box xcss={cardStyle}>
                      <Stack space="space.050">
                        <Lozenge appearance={blastRadius.unacknowledgedOwners > 0 ? 'removed' : 'success'} isBold>
                          HOP 2–3 · DOWNSTREAM OWNERS
                        </Lozenge>
                        <Text>{blastRadius.hiddenDownstreamOwners} multi-hop owner(s)</Text>
                        <Text>{blastRadius.unacknowledgedOwners} awaiting ack</Text>
                      </Stack>
                    </Box>
                  </Inline>
                </Stack>
              </Box>

              <DynamicTable
                emptyView={<Text>No downstream stakeholders mapped yet via Teamwork Graph or Jira links.</Text>}
                head={{
                  cells: [
                    { key: 'name', content: 'Stakeholder' },
                    { key: 'team', content: 'Team' },
                    { key: 'hop', content: 'Graph Distance' },
                    { key: 'rel', content: 'Relationship' },
                    { key: 'ack', content: 'Acknowledgment (G6)' },
                  ],
                }}
                rows={stakeholderRows}
              />
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.200">
              <Box xcss={cardStyle}>
                <Stack space="space.150">
                  <Heading as="h4">Capture FDA 21 CFR Part 11 SHA-256 Electronic Signature</Heading>
                  <Text>
                    Change Author: {change.authorName} ({change.authorId}). Separation of Duties strictly blocks author self-approval.
                  </Text>
                  <Inline space="space.150">
                    <Box>
                      <Textfield
                        name="signerName"
                        defaultValue={signerName}
                        onChange={(e) => setSignerName(e.target.value)}
                        placeholder="Signer Full Name"
                      />
                    </Box>
                    <Box>
                      <Select
                        inputId="signerRole"
                        options={ROLE_OPTIONS}
                        value={ROLE_OPTIONS.find((o) => o.value === signerRole)}
                        onChange={(opt) => {
                          if (opt && 'value' in opt) setSignerRole(opt.value as SignerRole);
                        }}
                      />
                    </Box>
                  </Inline>
                  <Textfield
                    name="rationale"
                    defaultValue={rationale}
                    onChange={(e) => setRationale(e.target.value)}
                    placeholder="21 CFR 11.50 Signed Meaning & Technical Rationale"
                  />
                  <Inline space="space.100">
                    <Button
                      appearance="primary"
                      isDisabled={busyAction !== null}
                      onClick={() => void handleSign(false)}
                    >
                      Sign & Append SHA-256 Block
                    </Button>
                    <Button
                      appearance="danger"
                      isDisabled={busyAction !== null}
                      onClick={() => void handleSign(true)}
                    >
                      Test Author Self-Approval (Should Block)
                    </Button>
                    <Button
                      appearance="subtle"
                      isDisabled={busyAction !== null}
                      onClick={() => void handleExportPacket()}
                    >
                      Generate Auditor Evidence Packet
                    </Button>
                  </Inline>
                </Stack>
              </Box>

              {issueSignatures.length > 0 && (
                <Stack space="space.100">
                  <Heading as="h4">Cryptographic Signature Blocks for {change.issueKey}</Heading>
                  {issueSignatures.map((sig) => {
                    const isRevoked = sig.changeSnapshotHash !== compliance.currentSnapshotHash;
                    const isRejected = sig.decision === 'REJECTED';
                    return (
                    <Box key={sig.blockHash} xcss={cardStyle}>
                      <Stack space="space.050">
                        <Inline space="space.100" alignBlock="center">
                          <Lozenge appearance={isRevoked || isRejected ? 'removed' : 'success'}>
                            BLOCK #{sig.index}
                          </Lozenge>
                          <Lozenge appearance={isRejected || isRevoked ? 'removed' : 'success'}>
                            {isRejected
                              ? isRevoked
                                ? 'REJECTED (Prior Rev)'
                                : 'REJECTED'
                              : isRevoked
                                ? 'REVOKED (Snapshot Drift)'
                                : 'VALID (Bound)'}
                          </Lozenge>
                          <Text weight="semibold">
                            {sig.signerName} ({sig.signerRole}) — {sig.decision}
                          </Text>
                          <Text>{sig.signedAt}</Text>
                        </Inline>
                        <Text>Meaning: {sig.meaning}</Text>
                        <Text>Rationale: {sig.rationale}</Text>
                        <Text>SHA-256: {sig.blockHash}</Text>
                        <Text>Prev Hash: {sig.prevHash}</Text>
                      </Stack>
                    </Box>
                    );
                  })}
                </Stack>
              )}

              {packetMarkdown && (
                <Stack space="space.100">
                  <Heading as="h4">Inspection-Ready Auditor Evidence Packet</Heading>
                  <CodeBlock language="markdown" text={packetMarkdown} />
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <IssuePanelApp />
  </React.StrictMode>
);
