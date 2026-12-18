import api, { route } from '@forge/api';
import { toIsoUtc } from '../core/authoring';
import { evaluateCompliance } from '../core/compliance';
import { buildIndustryDataset, INDUSTRY_PACKS, type IndustryPackId } from '../core/industryPacks';
import { appendSignatureBlock } from '../core/ledger';
import type { ChangeRecord } from '../core/types';
import { getLedger, saveChange, saveLedger } from './storage';

export interface ProvisionedJiraTicket {
  templateKey: string;
  liveKey: string;
  summary: string;
  riskClass: ChangeRecord['riskClass'];
  initialVerdict: 'BLOCKED' | 'IN_REVIEW' | 'CLEARED';
}

export interface LiveJiraProvisionResult {
  ok: boolean;
  industryPack: IndustryPackId;
  projectKey?: string;
  projectName?: string;
  linksCreated: number;
  created: ProvisionedJiraTicket[];
  message: string;
}

interface JiraProjectSummary {
  id: string;
  key: string;
  name: string;
}

/**
 * 1-Click Live Jira Provisioner for judges & regulated teams:
 * Phase 1: Creates 3 REAL Jira issues (BLOCKED, IN_REVIEW, CLEARED).
 * Phase 2: Wires REAL Jira `Relates` links BEFORE reading final `fields.updated` so Jira's
 *          link-induced timestamp bump never self-revokes the freshly signed CLEARED ticket!
 * Phase 3: Reads final post-link `fields.updated` & `fields.status`, saves to KVS, signs
 *          CLEARED ticket against exact final snapshot hash, and syncs `tracevault.compliance`.
 */
export async function provisionLiveJiraDemoIssues(
  requestedProjectKey?: string,
  currentUserAccountId?: string,
  industryPack: IndustryPackId = 'medtech'
): Promise<LiveJiraProvisionResult> {
  try {
    let targetProject: JiraProjectSummary | null = null;

    if (requestedProjectKey && requestedProjectKey.trim()) {
      const cleanKey = requestedProjectKey.trim().toUpperCase();
      const singleRes = await api
        .asUser()
        .requestJira(route`/rest/api/3/project/${cleanKey}`);
      if (singleRes.ok) {
        const p = (await singleRes.json()) as JiraProjectSummary;
        if (p?.key) targetProject = p;
      }
    }

    if (!targetProject) {
      const projRes = await api
        .asUser()
        .requestJira(route`/rest/api/3/project/search?maxResults=50`);
      if (!projRes.ok) {
        return {
          ok: false,
          industryPack,
          linksCreated: 0,
          created: [],
          message: `Unable to list Jira projects (HTTP ${projRes.status}). Ensure at least one Jira project exists on this site.`,
        };
      }
      const projBody = (await projRes.json()) as { values?: JiraProjectSummary[] };
      const projects = projBody.values ?? [];
      if (projects.length === 0) {
        return {
          ok: false,
          industryPack,
          linksCreated: 0,
          created: [],
          message: 'No Jira projects found on this site. Create any Jira project first, then click Provision Live Jira Tickets.',
        };
      }
      targetProject = projects[0];
    }

    let issueTypeName = 'Task';
    try {
      const metaRes = await api
        .asUser()
        .requestJira(route`/rest/api/3/project/${targetProject.key}`);
      if (metaRes.ok) {
        const meta = (await metaRes.json()) as {
          issueTypes?: Array<{ name?: string; subtask?: boolean; hierarchyLevel?: number }>;
        };
        const standard = (meta.issueTypes ?? []).filter(
          (t) =>
            !t.subtask &&
            t.name &&
            t.name.toLowerCase() !== 'epic' &&
            (t.hierarchyLevel === undefined || t.hierarchyLevel === 0)
        );
        const taskType =
          standard.find((t) => t.name?.toLowerCase() === 'task') ??
          standard.find((t) => t.name?.toLowerCase() === 'story');
        issueTypeName = taskType?.name ?? standard[0]?.name ?? 'Task';
      }
    } catch {
      // Default to Task
    }

    const demo = buildIndustryDataset(industryPack);
    const packMeta = INDUSTRY_PACKS.find((p) => p.id === industryPack) ?? INDUSTRY_PACKS[0];
    const [kBlocked, kReview, kCleared] = packMeta.sampleKeys;
    const templates: Array<{
      templateKey: string;
      initialVerdict: 'BLOCKED' | 'IN_REVIEW' | 'CLEARED';
      labels: string[];
    }> = [
      {
        templateKey: kBlocked,
        initialVerdict: 'BLOCKED',
        labels: ['regulated', 'fda-21cfr11', 'class-iii', `pack-${industryPack}`, 'tracevault-live'],
      },
      {
        templateKey: kReview,
        initialVerdict: 'IN_REVIEW',
        labels: ['regulated', 'fda-21cfr11', 'class-ii', `pack-${industryPack}`, 'tracevault-live'],
      },
      {
        templateKey: kCleared,
        initialVerdict: 'CLEARED',
        labels: ['regulated', 'fda-21cfr11', 'class-iii', `pack-${industryPack}`, 'tracevault-live'],
      },
    ];

    // Phase 1: Create all 3 Jira issues first
    const rawCreated: Array<{
      item: (typeof templates)[number];
      tpl: ChangeRecord;
      liveKey: string;
      createdSummary: string;
      provisionedDescription: string;
    }> = [];

    for (const item of templates) {
      const tpl = demo.changes[item.templateKey];
      const createdSummary = `[TraceVault ${tpl.riskClass}] ${tpl.summary}`;
      const provisionedDescription = `${tpl.description} (Provisioned by TraceVault [${packMeta.label}]. Edit this issue to watch real-time 21 CFR Part 11 Stale-SOP Drift & Snapshot Signature Invalidation trigger automatically.)`;
      const createRes = await api.asUser().requestJira(route`/rest/api/3/issue`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fields: {
            project: { key: targetProject.key },
            summary: createdSummary,
            issuetype: { name: issueTypeName },
            labels: item.labels,
            description: {
              type: 'doc',
              version: 1,
              content: [
                {
                  type: 'paragraph',
                  content: [{ type: 'text', text: provisionedDescription }],
                },
              ],
            },
          },
        }),
      });

      if (!createRes.ok) {
        const errText = await createRes.text();
        return {
          ok: false,
          industryPack,
          projectKey: targetProject.key,
          projectName: targetProject.name,
          linksCreated: 0,
          created: [],
          message: `Created ${rawCreated.length} tickets before Jira returned HTTP ${createRes.status}: ${errText.slice(0, 180)}`,
        };
      }

      const createdJson = (await createRes.json()) as { key: string };
      rawCreated.push({
        item,
        tpl,
        liveKey: createdJson.key.toUpperCase(),
        createdSummary,
        provisionedDescription,
      });
    }

    // Phase 2: Wire REAL Jira Issue Links (`Relates`) BEFORE capturing final `fields.updated` & signing!
    let linksCreated = 0;
    if (rawCreated.length >= 2) {
      const pairs: Array<[string, string]> = [
        [rawCreated[0].liveKey, rawCreated[1].liveKey],
        ...(rawCreated.length >= 3
          ? [[rawCreated[1].liveKey, rawCreated[2].liveKey] as [string, string]]
          : []),
      ];
      for (const [outwardKey, inwardKey] of pairs) {
        try {
          const linkRes = await api.asUser().requestJira(route`/rest/api/3/issueLink`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              type: { name: 'Relates' },
              inwardIssue: { key: inwardKey },
              outwardIssue: { key: outwardKey },
            }),
          });
          if (linkRes.ok) linksCreated++;
        } catch {
          // Ignore if link type name differs on custom Jira site
        }
      }
    }

    // Phase 3: Read FINAL post-link `fields.updated` & `fields.status`, persist KVS, sign CLEARED ticket, sync property
    const created: ProvisionedJiraTicket[] = [];
    let ledger = await getLedger();

    for (const entry of rawCreated) {
      const { item, tpl, liveKey, createdSummary, provisionedDescription } = entry;
      let liveUpdatedIso = new Date().toISOString();
      let liveStatus = tpl.jiraStatus;

      try {
        const readRes = await api
          .asUser()
          .requestJira(route`/rest/api/3/issue/${liveKey}?fields=updated,status`);
        if (readRes.ok) {
          const readJson = (await readRes.json()) as {
            fields?: { updated?: string; status?: { name?: string } };
          };
          if (readJson.fields?.updated) {
            liveUpdatedIso = toIsoUtc(readJson.fields.updated);
          }
          if (readJson.fields?.status?.name) {
            liveStatus = readJson.fields.status.name;
          }
        }
      } catch {
        // Fallback to current UTC ISO
      }

      const freshReviewIso = new Date(Date.parse(liveUpdatedIso) + 5_000).toISOString();
      const liveRecord: ChangeRecord = {
        ...tpl,
        issueKey: liveKey,
        summary: createdSummary,
        description: provisionedDescription,
        jiraStatus: liveStatus,
        authorId:
          item.initialVerdict === 'BLOCKED' && currentUserAccountId
            ? currentUserAccountId
            : tpl.authorId,
        lastModifiedAt: liveUpdatedIso,
        sops:
          item.initialVerdict === 'BLOCKED'
            ? tpl.sops
            : tpl.sops.map((s) => ({ ...s, lastReviewedAt: freshReviewIso })),
        isDemoRecord: false,
      };
      await saveChange(liveRecord);

      const matchingDemoSigs = demo.ledger.filter((b) => b.issueKey === item.templateKey);
      for (const sig of matchingDemoSigs) {
        const appended = appendSignatureBlock(ledger, {
          change: liveRecord,
          signerId: sig.signerId,
          signerName: sig.signerName,
          signerRole: sig.signerRole,
          meaning: sig.meaning,
          decision: sig.decision,
          rationale: sig.rationale,
        });
        if (appended.ok) {
          ledger = appended.ledger;
        }
      }

      // Sync Jira Issue Property (`tracevault.compliance`) so JQL / Workflows read live verdict
      try {
        const report = evaluateCompliance(liveRecord, ledger);
        await api
          .asUser()
          .requestJira(route`/rest/api/3/issue/${liveKey}/properties/tracevault.compliance`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              verdict: report.verdict,
              complianceScore: report.complianceScore,
              passedCount: report.passedCount,
              totalGates: report.gates.length,
              staleSignatureCount: report.staleSignatureCount,
              snapshotHash: report.currentSnapshotHash.slice(0, 16),
              industryPack,
              evaluatedAt: report.evaluatedAt,
            }),
          });
      } catch {
        // Non-fatal if issue property endpoint restricted
      }

      created.push({
        templateKey: item.templateKey,
        liveKey,
        summary: liveRecord.summary,
        riskClass: liveRecord.riskClass,
        initialVerdict: item.initialVerdict,
      });
    }

    await saveLedger(ledger);

    return {
      ok: true,
      industryPack,
      projectKey: targetProject.key,
      projectName: targetProject.name,
      linksCreated,
      created,
      message: `Provisioned ${created.length} REAL ${packMeta.label} Jira tickets in ${targetProject.key} (${created.map((c) => `${c.liveKey} [${c.initialVerdict}]`).join(', ')}) with ${linksCreated} live cross-issue graph links! Edit ${created[2]?.liveKey ?? created[0].liveKey} in Jira to watch Live Compliance Sentinel auto-revoke stale signatures & post a 21 CFR Part 11 alert comment.`,
    };
  } catch (err) {
    return {
      ok: false,
      industryPack,
      linksCreated: 0,
      created: [],
      message: `Live Jira provisioning failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
