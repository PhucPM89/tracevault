import api, { route } from '@forge/api';
import { buildMedTechDemoDataset } from '../core/demoSeed';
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
  projectKey?: string;
  projectName?: string;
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
  currentUserAccountId?: string
): Promise<LiveJiraProvisionResult> {
  try {
    const projRes = await api
      .asUser()
      .requestJira(route`/rest/api/3/project/search?maxResults=10`);

    if (!projRes.ok) {
      return {
        ok: false,
        created: [],
        message: `Unable to list Jira projects (HTTP ${projRes.status}). Ensure at least one Jira project exists on this site.`,
      };
    }

    const projBody = (await projRes.json()) as { values?: JiraProjectSummary[] };
    const projects = projBody.values ?? [];
    if (projects.length === 0) {
      return {
        ok: false,
        created: [],
        message: 'No Jira projects found on this site. Create any Jira project first, then click Provision Live Jira Tickets.',
      };
    }

    const targetProject =
      (requestedProjectKey
        ? projects.find((p) => p.key.toUpperCase() === requestedProjectKey.trim().toUpperCase())
        : undefined) ?? projects[0];

    // Pick a valid issue type (prefer Task, fallback to first non-subtask type)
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

    const demo = buildMedTechDemoDataset();
    const templates: Array<{
      templateKey: 'MED-401' | 'MED-402' | 'MED-403';
      initialVerdict: 'BLOCKED' | 'IN_REVIEW' | 'CLEARED';
      labels: string[];
    }> = [
      {
        templateKey: 'MED-401',
        initialVerdict: 'BLOCKED',
        labels: ['regulated', 'fda-21cfr11', 'class-iii', 'tracevault-live'],
      },
      {
        templateKey: 'MED-402',
        initialVerdict: 'IN_REVIEW',
        labels: ['regulated', 'fda-21cfr11', 'class-ii', 'tracevault-live'],
      },
      {
        templateKey: 'MED-403',
        initialVerdict: 'CLEARED',
        labels: ['regulated', 'fda-21cfr11', 'class-iii', 'tracevault-live'],
      },
    ];

    const created: ProvisionedJiraTicket[] = [];
    let ledger = await getLedger();

    for (const item of templates) {
      const tpl = demo.changes[item.templateKey];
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
                      text: `${tpl.description} (Provisioned by TraceVault for live FDA 21 CFR Part 11 / ISO 13485 testing. Edit this issue to watch real-time Stale-SOP Drift detection trigger automatically.)`,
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
          projectKey: targetProject.key,
          projectName: targetProject.name,
          created,
          message: `Created ${created.length} tickets before Jira returned HTTP ${createRes.status}: ${errText.slice(0, 180)}`,
        };
      }

      const createdJson = (await createRes.json()) as { key: string };
      const liveKey = createdJson.key.toUpperCase();
      const nowIso = new Date().toISOString();

      // Anchor timestamps cleanly so BLOCKED stays drifted while CLEARED stays fresh
      const liveRecord: ChangeRecord = {
        ...tpl,
        issueKey: liveKey,
        authorId:
          item.templateKey === 'MED-401' && currentUserAccountId
            ? currentUserAccountId
            : tpl.authorId,
        lastModifiedAt:
          item.initialVerdict === 'CLEARED'
            ? tpl.lastModifiedAt
            : nowIso,
        isDemoRecord: false,
      };
      await saveChange(liveRecord);

      // Copy corresponding independent e-signatures onto the live IN_REVIEW / CLEARED Jira keys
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
      projectKey: targetProject.key,
      projectName: targetProject.name,
      created,
      message: `Provisioned ${created.length} REAL Jira tickets in project ${targetProject.key} (${created.map((c) => `${c.liveKey} [${c.initialVerdict}]`).join(', ')}). Open any ticket to test TraceVault live, edit it to trigger Stale-SOP Drift, or attach TraceVault Release Lock to your workflow!`,
    };
  } catch (err) {
    return {
      ok: false,
      created: [],
      message: `Live Jira provisioning failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
