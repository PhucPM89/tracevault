import api, { route } from '@forge/api';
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
 * Discovers the site's first accessible Jira project (or uses `requestedProjectKey`),
 * creates 3 REAL Jira issues mirroring the FDA 21 CFR Part 11 scenarios
 * (Class III BLOCKED, Class II IN_REVIEW, Class III CLEARED), and registers them in
 * Forge KVS so live Jira edits trigger `avi:jira:updated:issue` SOP drift detection
 * and `jira:workflowValidator` release locks immediately.
 */
export async function provisionLiveJiraDemoIssues(
  requestedProjectKey?: string,
  currentUserAccountId?: string,
  industryPack: IndustryPackId = 'medtech'
): Promise<LiveJiraProvisionResult> {
  try {
    const projRes = await api
      .asUser()
      .requestJira(route`/rest/api/3/project/search?maxResults=10`);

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

    const targetProject =
      (requestedProjectKey
        ? projects.find((p) => p.key.toUpperCase() === requestedProjectKey.trim().toUpperCase())
        : undefined) ?? projects[0];

    let issueTypeName = 'Task';
    try {
      const metaRes = await api
        .asUser()
        .requestJira(route`/rest/api/3/project/${targetProject.key}`);
      if (metaRes.ok) {
        const meta = (await metaRes.json()) as {
          issueTypes?: Array<{ name?: string; subtask?: boolean }>;
        };
        const standard = (meta.issueTypes ?? []).filter((t) => !t.subtask && t.name);
        const taskType = standard.find((t) => t.name?.toLowerCase() === 'task');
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

    const created: ProvisionedJiraTicket[] = [];
    let ledger = await getLedger();

    for (const item of templates) {
      const tpl = demo.changes[item.templateKey];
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
            summary: `[TraceVault ${tpl.riskClass}] ${tpl.summary}`,
            issuetype: { name: issueTypeName },
            labels: item.labels,
            description: {
              type: 'doc',
              version: 1,
              content: [
                {
                  type: 'paragraph',
                  content: [
                    {
                      type: 'text',
                      text: provisionedDescription,
                    },
                  ],
                },
              ],
            },
          },
        }),
      });

      if (!createRes.ok) {
        const errText = await createRes.text();
        return {
          ok: created.length > 0,
          industryPack,
          projectKey: targetProject.key,
          projectName: targetProject.name,
          linksCreated: 0,
          created,
          message: `Created ${created.length} tickets before Jira returned HTTP ${createRes.status}: ${errText.slice(0, 180)}`,
        };
      }

      const createdJson = (await createRes.json()) as { key: string };
      const liveKey = createdJson.key.toUpperCase();
      const createdSummary = `[TraceVault ${tpl.riskClass}] ${tpl.summary}`;
      let liveUpdatedIso = new Date().toISOString();
      try {
        const readRes = await api
          .asUser()
          .requestJira(route`/rest/api/3/issue/${liveKey}?fields=updated,status`);
        if (readRes.ok) {
          const readJson = (await readRes.json()) as { fields?: { updated?: string } };
          if (readJson.fields?.updated) {
            const p = Date.parse(readJson.fields.updated);
            if (!Number.isNaN(p)) liveUpdatedIso = new Date(p).toISOString();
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

      // Sync Jira Issue Property (`tracevault.compliance`) so JQL / Workflows can read verdict directly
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

    // Wire REAL Jira Issue Links (`Relates`) across the 3 created tickets for live Teamwork Graph / Blast Radius edges
    let linksCreated = 0;
    if (created.length >= 2) {
      const pairs: Array<[string, string]> = [
        [created[0].liveKey, created[1].liveKey],
        ...(created.length >= 3 ? [[created[1].liveKey, created[2].liveKey] as [string, string]] : []),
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
          if (linkRes.ok) {
            linksCreated++;
          }
        } catch {
          // Ignore if link type name differs on custom Jira site
        }
      }
    }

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
