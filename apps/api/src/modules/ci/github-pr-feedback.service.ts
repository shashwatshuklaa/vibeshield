import {
  formatSafeError,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  ProjectRepositoryConnectionModel,
} from '@vibeshield/database';
import type { PrFeedbackStatus, SecurityGateResult } from '@vibeshield/types';
import type { GitHubRuntimeConfig } from '../../config/env.js';
import { createGitHubClient, type GitHubClient } from '../github/github.client.js';

export interface PostPrFeedbackInput {
  organizationId: string;
  projectId: string;
  scanId: string;
  commitSha: string;
  branch: string;
  pullRequestNumber: number | null;
  gate: SecurityGateResult;
  dashboardBaseUrl?: string;
}

export interface PostPrFeedbackResult {
  status: PrFeedbackStatus;
  githubCheckRunId: number | null;
  githubCommentId: number | null;
  message?: string;
}

function buildFeedbackSummaryMarkdown(input: PostPrFeedbackInput, marker: string): string {
  const { gate } = input;
  const f = gate.findingSummary;
  const lines = [
    marker,
    `### VibeShield Security Gate: **${gate.outcome}**`,
    `- **Commit:** \`${input.commitSha.slice(0, 12)}\` (\`${input.branch}\`)`,
    `- **Enforcement Mode:** ${gate.enforcementMode ?? 'ENFORCED'} (Policy v${gate.policyVersion ?? 1})`,
  ];
  if (f) {
    lines.push(
      `- **Findings:** Total=${f.totalFindings} | Critical=${f.criticalCount} | High=${f.highCount} | Medium=${f.mediumCount} | Low=${f.lowCount}`
    );
  }
  if (gate.reasons.length > 0) {
    lines.push('', '**Gate Evaluation:**');
    for (const r of gate.reasons) {
      lines.push(`- \`${r.code}\`: ${r.message}`);
    }
  }
  if (input.dashboardBaseUrl) {
    lines.push(
      '',
      `[View Scan Details in VibeShield](${input.dashboardBaseUrl}/scans/${input.scanId})`
    );
  }
  return lines.join('\n');
}

export async function postIdempotentPrFeedback(
  input: PostPrFeedbackInput,
  deps: {
    githubConfig?: GitHubRuntimeConfig | null;
    githubClient?: GitHubClient | null;
    fetchFn?: typeof fetch;
  } = {}
): Promise<PostPrFeedbackResult> {
  try {
    const conn = await ProjectRepositoryConnectionModel.findOne({
      organizationId: input.organizationId,
      projectId: input.projectId,
      isActive: true,
    }).lean();

    if (!conn) {
      return {
        status: 'FAILED',
        githubCheckRunId: null,
        githubCommentId: null,
        message: 'No active repository connection',
      };
    }

    const inst = await GitHubInstallationModel.findOne({
      _id: conn.installationRecordId,
      organizationId: input.organizationId,
      status: GitHubInstallationStatusValue.ACTIVE,
      isActive: true,
    }).lean();

    if (!inst) {
      return {
        status: 'FAILED',
        githubCheckRunId: null,
        githubCommentId: null,
        message: 'GitHub installation inactive',
      };
    }

    const perms = (inst.grantedPermissions ?? {}) as Record<string, string>;
    const hasChecksWrite = perms.checks === 'write';
    const hasStatusesWrite = perms.statuses === 'write';
    const hasPrWrite = perms.pull_requests === 'write';

    if (!hasChecksWrite && !hasStatusesWrite && (!hasPrWrite || !input.pullRequestNumber)) {
      return {
        status: 'SKIPPED_INSUFFICIENT_PERMISSIONS',
        githubCheckRunId: null,
        githubCommentId: null,
        message:
          'GitHub App installation does not have checks:write, statuses:write, or pull_requests:write permission.',
      };
    }

    const client =
      deps.githubClient ??
      (deps.githubConfig ? createGitHubClient({ config: deps.githubConfig }) : null);
    if (!client || !client.createInstallationAccessToken) {
      return {
        status: 'SKIPPED_INSUFFICIENT_PERMISSIONS',
        githubCheckRunId: null,
        githubCommentId: null,
        message: 'GitHub App client is not configured on this server.',
      };
    }

    const installationToken = await client.createInstallationAccessToken(inst.githubInstallationId);
    const fetchImpl = deps.fetchFn ?? fetch;
    const marker = `<!-- vibeshield-ci-gate:${input.projectId}:${input.commitSha} -->`;
    const summaryText = buildFeedbackSummaryMarkdown(input, marker);

    const ghHeaders = {
      Authorization: `Bearer ${installationToken}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'VibeShield-CI/1.0',
      'X-GitHub-Api-Version': '2022-11-28',
    };

    try {
      if (hasChecksWrite) {
        const conclusion =
          input.gate.outcome === 'PASSED'
            ? 'success'
            : input.gate.outcome === 'WARNING'
              ? 'neutral'
              : 'failure';
        const res = await fetchImpl(
          `https://api.github.com/repos/${conn.ownerLogin}/${conn.repoName}/check-runs`,
          {
            method: 'POST',
            headers: { ...ghHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({
              name: 'VibeShield Security Gate',
              head_sha: input.commitSha,
              external_id: `vibeshield-${input.scanId}`,
              status: 'completed',
              conclusion,
              output: {
                title: `Security Gate: ${input.gate.outcome}`,
                summary: summaryText,
              },
            }),
          }
        );
        if (res.ok) {
          const data = (await res.json()) as { id?: number };
          return {
            status: 'POSTED_CHECK',
            githubCheckRunId: typeof data.id === 'number' ? data.id : null,
            githubCommentId: null,
          };
        }
      }

      if (hasStatusesWrite) {
        const state =
          input.gate.outcome === 'PASSED' || input.gate.outcome === 'WARNING'
            ? 'success'
            : input.gate.outcome === 'BLOCKED'
              ? 'failure'
              : 'error';
        const res = await fetchImpl(
          `https://api.github.com/repos/${conn.ownerLogin}/${conn.repoName}/statuses/${input.commitSha}`,
          {
            method: 'POST',
            headers: { ...ghHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({
              state,
              context: 'VibeShield Security Gate',
              description: input.gate.reasons[0]?.message?.slice(0, 140) ?? input.gate.outcome,
            }),
          }
        );
        if (res.ok) {
          return {
            status: 'POSTED_STATUS',
            githubCheckRunId: null,
            githubCommentId: null,
          };
        }
      }

      if (hasPrWrite && input.pullRequestNumber) {
        // Idempotent comment upsert: find existing comment with marker
        const listRes = await fetchImpl(
          `https://api.github.com/repos/${conn.ownerLogin}/${conn.repoName}/issues/${input.pullRequestNumber}/comments?per_page=50`,
          { method: 'GET', headers: ghHeaders }
        );
        let existingCommentId: number | null = null;
        if (listRes.ok) {
          const comments = (await listRes.json()) as Array<{ id?: number; body?: string }>;
          const found = comments.find((c) => typeof c.body === 'string' && c.body.includes(marker));
          if (found && typeof found.id === 'number') {
            existingCommentId = found.id;
          }
        }

        const targetUrl = existingCommentId
          ? `https://api.github.com/repos/${conn.ownerLogin}/${conn.repoName}/issues/comments/${existingCommentId}`
          : `https://api.github.com/repos/${conn.ownerLogin}/${conn.repoName}/issues/${input.pullRequestNumber}/comments`;
        const method = existingCommentId ? 'PATCH' : 'POST';

        const commentRes = await fetchImpl(targetUrl, {
          method,
          headers: { ...ghHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({ body: summaryText }),
        });
        if (commentRes.ok) {
          const data = (await commentRes.json()) as { id?: number };
          return {
            status: 'POSTED_COMMENT',
            githubCheckRunId: null,
            githubCommentId: typeof data.id === 'number' ? data.id : existingCommentId,
          };
        }
      }

      return {
        status: 'FAILED',
        githubCheckRunId: null,
        githubCommentId: null,
        message: 'GitHub API rejected PR feedback request',
      };
    } finally {
      await client.revokeInstallationAccessToken?.(installationToken).catch(() => undefined);
    }
  } catch (error) {
    return {
      status: 'FAILED',
      githubCheckRunId: null,
      githubCommentId: null,
      message: formatSafeError(error),
    };
  }
}
