#!/usr/bin/env node
import { runCiSecurityGate } from './index.js';

async function main(): Promise<void> {
  const apiUrl = process.env.VIBESHIELD_API_URL ?? '';
  const ciToken = process.env.VIBESHIELD_CI_TOKEN ?? '';
  const organizationId = process.env.VIBESHIELD_ORG_ID ?? '';
  const projectId = process.env.VIBESHIELD_PROJECT_ID ?? '';
  const commitSha = process.env.VIBESHIELD_COMMIT_SHA ?? process.env.GITHUB_SHA ?? '';
  const branch =
    process.env.VIBESHIELD_BRANCH ??
    process.env.GITHUB_HEAD_REF ??
    process.env.GITHUB_REF_NAME ??
    '';
  const prRaw = process.env.VIBESHIELD_PR_NUMBER;
  const pullRequestNumber =
    prRaw && /^\d+$/.test(prRaw.trim()) ? Number.parseInt(prRaw.trim(), 10) : null;
  const workflowRunId = process.env.GITHUB_RUN_ID ?? null;

  const result = await runCiSecurityGate({
    apiUrl,
    ciToken,
    organizationId,
    projectId,
    commitSha,
    branch,
    pullRequestNumber,
    workflowRunId,
  });

  process.stdout.write(`${JSON.stringify(result.output, null, 2)}\n`);
  process.exitCode = result.exitCode;
}

void main();
