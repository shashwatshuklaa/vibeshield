import * as React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Eye,
  GitPullRequest,
  History,
  Sparkles,
  Wrench,
  XCircle,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useAnalyzeFindingMutation,
  useCreateRemediationPrMutation,
  useDecideSuggestionMutation,
  useFindingAiAuditQuery,
  useFindingAnalysisQuery,
  useFindingGitHubCapabilityQuery,
  useFindingPullRequestsQuery,
  useFindingSuggestionsQuery,
  useGenerateSuggestionMutation,
  usePatchPreviewQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import type { AiConfidenceLevel, RemediationSuggestionStatus } from '@/types/api';

function confidenceVariant(level: AiConfidenceLevel): 'success' | 'warning' | 'neutral' {
  if (level === 'HIGH') return 'success';
  if (level === 'MEDIUM') return 'warning';
  return 'neutral';
}

function suggestionStatusVariant(
  status: RemediationSuggestionStatus
): 'success' | 'danger' | 'warning' {
  if (status === 'APPROVED') return 'success';
  if (status === 'REJECTED') return 'danger';
  return 'warning';
}

export interface FindingAiAssistantProps {
  organizationId: string;
  projectId: string;
  findingId: string;
  allowTriage: boolean;
}

export function FindingAiAssistant({
  organizationId,
  projectId,
  findingId,
  allowTriage,
}: FindingAiAssistantProps) {
  const analysisQuery = useFindingAnalysisQuery(organizationId, projectId, findingId);
  const suggestionsQuery = useFindingSuggestionsQuery(organizationId, projectId, findingId);

  const analyzeMutation = useAnalyzeFindingMutation(organizationId, projectId, findingId);
  const generateSuggestionMutation = useGenerateSuggestionMutation(
    organizationId,
    projectId,
    findingId
  );
  const decideMutation = useDecideSuggestionMutation(organizationId, projectId, findingId);

  const [selectedSuggestionId, setSelectedSuggestionId] = React.useState<string | null>(null);
  const [previewEnabled, setPreviewEnabled] = React.useState(false);
  const [reviewNote, setReviewNote] = React.useState('');
  const [baseBranch, setBaseBranch] = React.useState('');
  const [confirmCreatePr, setConfirmCreatePr] = React.useState(false);
  const [actionError, setActionError] = React.useState<string | null>(null);

  const analysis = analysisQuery.data ?? null;
  const suggestions = suggestionsQuery.data ?? [];
  const activeSuggestion =
    suggestions.find((s) => s.id === selectedSuggestionId) ?? suggestions[0] ?? null;

  const previewQuery = usePatchPreviewQuery(
    organizationId,
    projectId,
    findingId,
    activeSuggestion?.id ?? null,
    previewEnabled
  );
  const auditQuery = useFindingAiAuditQuery(organizationId, projectId, findingId);
  const capabilityQuery = useFindingGitHubCapabilityQuery(organizationId, projectId, findingId);
  const pullRequestsQuery = useFindingPullRequestsQuery(organizationId, projectId, findingId);
  const createPrMutation = useCreateRemediationPrMutation(organizationId, projectId, findingId);

  React.useEffect(() => {
    setSelectedSuggestionId(null);
    setPreviewEnabled(false);
    setReviewNote('');
    setConfirmCreatePr(false);
    setActionError(null);
  }, [findingId]);

  React.useEffect(() => {
    if (capabilityQuery.data?.defaultBranch && !baseBranch) {
      setBaseBranch(capabilityQuery.data.defaultBranch);
    }
  }, [capabilityQuery.data?.defaultBranch, baseBranch]);

  React.useEffect(() => {
    setPreviewEnabled(false);
  }, [activeSuggestion?.id]);

  const handleAnalyze = async () => {
    setActionError(null);
    try {
      await analyzeMutation.mutateAsync(undefined);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to analyze finding.');
    }
  };

  const handleGenerateSuggestion = async () => {
    setActionError(null);
    try {
      const created = await generateSuggestionMutation.mutateAsync({
        ...(analysis?.id ? { analysisId: analysis.id } : {}),
      });
      setSelectedSuggestionId(created.id);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to generate remediation suggestion.'
      );
    }
  };

  const handleDecision = async (
    suggestionId: string,
    patchVersion: number,
    decision: 'APPROVED' | 'REJECTED'
  ) => {
    setActionError(null);
    try {
      await decideMutation.mutateAsync({
        suggestionId,
        patchVersion,
        decision,
        ...(reviewNote.trim() ? { note: reviewNote.trim() } : {}),
      });
      setReviewNote('');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to record review decision.');
    }
  };

  return (
    <div className="flex flex-col gap-4 border-t border-zinc-800 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          <span className="text-xs font-semibold text-zinc-100">
            AI Vulnerability Analysis & Remediation
          </span>
        </div>
        {allowTriage ? (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={analyzeMutation.isPending}
              onClick={() => void handleAnalyze()}
            >
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              {analyzeMutation.isPending ? 'Analyzing...' : 'Analyze Finding'}
            </Button>
            <Button
              size="sm"
              disabled={generateSuggestionMutation.isPending}
              onClick={() => void handleGenerateSuggestion()}
            >
              <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
              {generateSuggestionMutation.isPending ? 'Generating...' : 'Suggest Remediation'}
            </Button>
          </div>
        ) : null}
      </div>

      <div className="rounded-md border border-amber-500/25 bg-amber-950/20 px-3 py-2 text-[11px] text-amber-200/90">
        AI-generated outputs are unverified and review-only. Generating or approving a suggestion
        never modifies repository files or marks a finding RESOLVED. Automated redaction is applied
        before submission, though complete secret removal is not guaranteed.
      </div>

      {actionError ? <ErrorState title="AI action failed" message={actionError} /> : null}

      {/* Analysis Section */}
      {analysisQuery.isLoading ? (
        <LoadingState label="Loading saved AI analysis..." />
      ) : analysisQuery.isError ? (
        <ErrorState
          message={analysisQuery.error.message}
          onRetry={() => void analysisQuery.refetch()}
        />
      ) : analysis ? (
        <div className="flex flex-col gap-3 rounded-md border border-zinc-800 bg-zinc-950/60 p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Badge variant={confidenceVariant(analysis.confidence)}>
                {analysis.confidence} CONFIDENCE
              </Badge>
              <span className="text-[11px] text-zinc-500">
                {analysis.provider} · {analysis.model}
              </span>
            </div>
            <span className="text-[11px] text-zinc-500">{formatDateTime(analysis.createdAt)}</span>
          </div>

          <div>
            <div className="font-medium text-zinc-200">Explanation</div>
            <p className="mt-0.5 text-zinc-400">{analysis.plainLanguageExplanation}</p>
          </div>

          <div>
            <div className="font-medium text-zinc-200">Why It Matters & Impact</div>
            <p className="mt-0.5 text-zinc-400">{analysis.whyItMatters}</p>
            <p className="mt-1 text-zinc-400">{analysis.impactAndAttackScenario}</p>
          </div>

          <div>
            <div className="font-medium text-zinc-200">Root Cause</div>
            <p className="mt-0.5 text-zinc-400">{analysis.rootCause}</p>
          </div>

          {analysis.confirmedFacts.length > 0 || analysis.aiHypotheses.length > 0 ? (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded border border-zinc-800/80 p-2">
                <div className="text-[11px] font-medium text-emerald-300">Confirmed Facts</div>
                <ul className="mt-1 list-disc pl-4 text-[11px] text-zinc-400">
                  {analysis.confirmedFacts.map((fact, idx) => (
                    <li key={idx}>{fact}</li>
                  ))}
                </ul>
              </div>
              <div className="rounded border border-zinc-800/80 p-2">
                <div className="text-[11px] font-medium text-amber-300">AI Hypotheses</div>
                <ul className="mt-1 list-disc pl-4 text-[11px] text-zinc-400">
                  {analysis.aiHypotheses.map((hyp, idx) => (
                    <li key={idx}>{hyp}</li>
                  ))}
                </ul>
              </div>
            </div>
          ) : null}

          {analysis.recommendedSteps.length > 0 ? (
            <div>
              <div className="font-medium text-zinc-200">Recommended Steps</div>
              <ol className="mt-1 list-decimal pl-4 text-zinc-400">
                {analysis.recommendedSteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ol>
            </div>
          ) : null}

          {analysis.validationSteps.length > 0 ? (
            <div>
              <div className="font-medium text-zinc-200">Validation Steps</div>
              <ul className="mt-1 list-disc pl-4 text-zinc-400">
                {analysis.validationSteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="text-[11px] text-zinc-400">
            <span className="font-medium text-zinc-300">Confidence notes:</span>{' '}
            {analysis.confidenceExplanation}
          </div>

          {analysis.missingEvidence.length > 0 ? (
            <div className="rounded border border-amber-500/30 bg-amber-950/20 p-2 text-[11px] text-amber-200">
              <div className="flex items-center gap-1.5 font-medium">
                <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                Missing Evidence
              </div>
              <ul className="mt-1 list-disc pl-4">
                {analysis.missingEvidence.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : (
        <p className="text-[11px] text-zinc-500">No AI analysis generated for this finding yet.</p>
      )}

      {/* Remediation Suggestions Section */}
      <div className="flex flex-col gap-2">
        <div className="text-xs font-semibold text-zinc-200">
          Remediation Suggestions ({suggestions.length})
        </div>

        {suggestionsQuery.isLoading ? (
          <LoadingState label="Loading remediation suggestions..." />
        ) : suggestionsQuery.isError ? (
          <ErrorState
            message={suggestionsQuery.error.message}
            onRetry={() => void suggestionsQuery.refetch()}
          />
        ) : suggestions.length === 0 ? (
          <p className="text-[11px] text-zinc-500">No remediation suggestions generated yet.</p>
        ) : (
          <>
            <div className="flex flex-wrap gap-1.5">
              {suggestions.map((sug) => (
                <button
                  key={sug.id}
                  type="button"
                  onClick={() => setSelectedSuggestionId(sug.id)}
                  className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11px] transition-colors ${
                    activeSuggestion?.id === sug.id
                      ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-200'
                      : 'border-zinc-800 bg-zinc-950/60 text-zinc-300 hover:bg-zinc-900'
                  }`}
                >
                  <span className="truncate max-w-[160px]">{sug.title}</span>
                  <Badge variant={suggestionStatusVariant(sug.status)}>{sug.status}</Badge>
                </button>
              ))}
            </div>

            {activeSuggestion ? (
              <div className="flex flex-col gap-3 rounded-md border border-zinc-800 bg-zinc-950/60 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-zinc-100">
                    {activeSuggestion.title}{' '}
                    <span className="font-mono text-[11px] text-zinc-400">
                      (v{activeSuggestion.patchVersion})
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setPreviewEnabled((prev) => !prev)}
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      {previewEnabled
                        ? 'Hide Patch Preview'
                        : `Preview Patch v${activeSuggestion.patchVersion}`}
                    </Button>
                    <Badge variant={confidenceVariant(activeSuggestion.confidence)}>
                      {activeSuggestion.confidence}
                    </Badge>
                    <Badge variant={suggestionStatusVariant(activeSuggestion.status)}>
                      {activeSuggestion.status}
                    </Badge>
                  </div>
                </div>

                {previewEnabled ? (
                  <div className="flex flex-col gap-2 rounded border border-zinc-700/80 bg-zinc-900/50 p-2.5 text-[11px]">
                    {previewQuery.isLoading ? (
                      <LoadingState label="Validating patch preview..." />
                    ) : previewQuery.isError ? (
                      <ErrorState
                        message={previewQuery.error.message}
                        onRetry={() => void previewQuery.refetch()}
                      />
                    ) : previewQuery.data ? (
                      <>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-amber-200">
                            AI-Generated Patch Preview (Unverified · Patch v
                            {previewQuery.data.suggestion.patchVersion})
                          </span>
                          <Badge
                            variant={
                              previewQuery.data.validation.patchStructureValid
                                ? 'success'
                                : 'warning'
                            }
                          >
                            {previewQuery.data.validation.patchStructureValid
                              ? 'STRUCTURE VALID'
                              : 'EXPLANATION ONLY'}
                          </Badge>
                        </div>

                        {previewQuery.data.suggestion.structuredPatch?.files.map((file) => (
                          <div
                            key={file.filePath}
                            className="rounded border border-zinc-800 bg-zinc-950/80 p-2"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1 font-mono text-[11px] text-zinc-200">
                              <span>
                                {file.operation}: {file.filePath}
                              </span>
                              <span className="text-[10px] text-zinc-500">
                                baseSha256:{' '}
                                {file.expectedBaseSha256
                                  ? file.expectedBaseSha256.slice(0, 12)
                                  : 'unavailable'}
                              </span>
                            </div>
                            <p className="mt-1 text-zinc-400">{file.explanation}</p>
                            <pre className="mt-1.5 overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-[11px] text-zinc-200">
                              {file.unifiedDiff}
                            </pre>
                          </div>
                        ))}

                        {previewQuery.data.validation.warnings.length > 0 ? (
                          <div className="text-amber-300">
                            Warnings: {previewQuery.data.validation.warnings.join('; ')}
                          </div>
                        ) : null}

                        <div className="rounded border border-zinc-800 bg-zinc-950/60 p-2 text-zinc-400">
                          <div className="font-medium text-zinc-300">
                            Patch Application Status:{' '}
                            {previewQuery.data.applicationCapability.supported
                              ? 'Available'
                              : 'Unavailable (Read-Only Integration)'}
                          </div>
                          <p className="mt-0.5">{previewQuery.data.applicationCapability.reason}</p>
                        </div>

                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <div>
                            <div className="font-medium text-emerald-300">Checks Performed</div>
                            <ul className="mt-0.5 list-disc pl-4 text-zinc-400">
                              {previewQuery.data.validation.performedChecks.map((c, idx) => (
                                <li key={idx}>{c}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <div className="font-medium text-zinc-300">Not Performed</div>
                            <ul className="mt-0.5 list-disc pl-4 text-zinc-400">
                              {previewQuery.data.validation.notPerformedChecks.map((c, idx) => (
                                <li key={idx}>{c}</li>
                              ))}
                            </ul>
                          </div>
                        </div>
                      </>
                    ) : null}
                  </div>
                ) : null}

                <p className="text-zinc-400">{activeSuggestion.explanation}</p>

                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-zinc-300">
                    <span>Proposed Changes (Review-Only — Not Applied)</span>
                  </div>
                  {activeSuggestion.proposedChanges ? (
                    <pre className="overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px] text-zinc-200">
                      {activeSuggestion.proposedChanges}
                    </pre>
                  ) : (
                    <div className="rounded border border-zinc-800 bg-zinc-950/80 p-2.5 text-[11px] text-zinc-400">
                      No code patch generated: available evidence is insufficient to produce a safe
                      patch without fabricating source code.
                    </div>
                  )}
                </div>

                {activeSuggestion.affectedFiles.length > 0 ? (
                  <div className="text-[11px] text-zinc-400">
                    <span className="font-medium text-zinc-300">Potentially affected files:</span>{' '}
                    <span className="font-mono">{activeSuggestion.affectedFiles.join(', ')}</span>
                  </div>
                ) : null}

                {activeSuggestion.validationInstructions.length > 0 ? (
                  <div>
                    <div className="text-[11px] font-medium text-zinc-300">
                      Validation Instructions
                    </div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] text-zinc-400">
                      {activeSuggestion.validationInstructions.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {activeSuggestion.missingEvidence.length > 0 ? (
                  <div className="text-[11px] text-amber-300">
                    Missing evidence: {activeSuggestion.missingEvidence.join('; ')}
                  </div>
                ) : null}

                {activeSuggestion.reviewNote ? (
                  <div className="text-[11px] text-zinc-400">
                    <span className="font-medium text-zinc-300">Review note:</span>{' '}
                    {activeSuggestion.reviewNote}
                  </div>
                ) : null}

                {allowTriage && activeSuggestion.status === 'PENDING_REVIEW' ? (
                  <div className="flex flex-col gap-2 border-t border-zinc-800 pt-2.5">
                    <Input
                      aria-label="Suggestion review note"
                      value={reviewNote}
                      onChange={(e) => setReviewNote(e.target.value)}
                      placeholder="Optional review note before approving or rejecting..."
                      className="h-8 text-xs"
                    />
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        disabled={decideMutation.isPending}
                        onClick={() =>
                          void handleDecision(
                            activeSuggestion.id,
                            activeSuggestion.patchVersion,
                            'APPROVED'
                          )
                        }
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                        Approve Patch v{activeSuggestion.patchVersion}
                      </Button>
                      <Button
                        size="sm"
                        variant="destructive"
                        disabled={decideMutation.isPending}
                        onClick={() =>
                          void handleDecision(
                            activeSuggestion.id,
                            activeSuggestion.patchVersion,
                            'REJECTED'
                          )
                        }
                      >
                        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                        Reject Patch v{activeSuggestion.patchVersion}
                      </Button>
                    </div>
                  </div>
                ) : null}

                {allowTriage && activeSuggestion.status === 'APPROVED' ? (
                  <div className="flex flex-col gap-2 border-t border-zinc-800 pt-2.5">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-zinc-200">
                      <span className="inline-flex items-center gap-1.5">
                        <GitPullRequest
                          className="h-3.5 w-3.5 text-emerald-400"
                          aria-hidden="true"
                        />
                        GitHub Remediation Branch & Pull Request (Patch v
                        {activeSuggestion.approvedPatchVersion ?? activeSuggestion.patchVersion})
                      </span>
                      <Badge variant={capabilityQuery.data?.writeSupported ? 'success' : 'neutral'}>
                        {capabilityQuery.data?.writeSupported ? 'WRITE READY' : 'READ-ONLY'}
                      </Badge>
                    </div>
                    {capabilityQuery.isLoading ? (
                      <span className="text-[11px] text-zinc-500">
                        Verifying GitHub installation permissions...
                      </span>
                    ) : capabilityQuery.data?.writeSupported ? (
                      <>
                        <div className="flex flex-wrap items-center gap-2">
                          <Input
                            aria-label="Target base branch"
                            value={baseBranch}
                            onChange={(e) => setBaseBranch(e.target.value)}
                            placeholder={capabilityQuery.data.defaultBranch ?? 'main'}
                            className="h-8 w-44 text-xs"
                          />
                          <Button
                            size="sm"
                            disabled={!confirmCreatePr || createPrMutation.isPending}
                            onClick={() => {
                              setActionError(null);
                              void createPrMutation
                                .mutateAsync({
                                  suggestionId: activeSuggestion.id,
                                  patchVersion:
                                    activeSuggestion.approvedPatchVersion ??
                                    activeSuggestion.patchVersion,
                                  ...(baseBranch.trim() ? { baseBranch: baseBranch.trim() } : {}),
                                })
                                .then(() => setConfirmCreatePr(false))
                                .catch((err) =>
                                  setActionError(
                                    err instanceof Error
                                      ? err.message
                                      : 'Failed to create remediation pull request.'
                                  )
                                );
                            }}
                          >
                            <GitPullRequest className="h-3.5 w-3.5" aria-hidden="true" />
                            {createPrMutation.isPending
                              ? 'Creating Branch & PR...'
                              : 'Create Remediation PR'}
                          </Button>
                        </div>
                        <label className="flex items-center gap-2 text-[11px] text-zinc-400">
                          <input
                            type="checkbox"
                            checked={confirmCreatePr}
                            onChange={(e) => setConfirmCreatePr(e.target.checked)}
                          />
                          Confirm creating a dedicated remediation branch and PR (never auto-merged;
                          finding stays OPEN until re-scanned).
                        </label>
                      </>
                    ) : (
                      <p className="text-[11px] text-zinc-400">
                        {capabilityQuery.data?.reason ??
                          'GitHub write permissions (contents: write, pull_requests: write) are required. An Organization Owner or Admin can upgrade permissions in Integrations.'}
                      </p>
                    )}
                  </div>
                ) : null}
              </div>
            ) : null}
          </>
        )}
      </div>

      {/* Remediation Pull Requests */}
      {pullRequestsQuery.data && pullRequestsQuery.data.length > 0 ? (
        <div className="flex flex-col gap-2 border-t border-zinc-800/80 pt-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-zinc-300">
            <GitPullRequest className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            Remediation Pull Requests ({pullRequestsQuery.data.length})
          </div>
          <ul className="flex flex-col gap-1.5 text-[11px]">
            {pullRequestsQuery.data.map((pr) => (
              <li
                key={pr.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950/60 px-2.5 py-2"
              >
                <div>
                  <div className="font-mono text-zinc-200">
                    {pr.remediationBranch} → {pr.baseBranch} (v{pr.approvedPatchVersion})
                  </div>
                  <div className="text-zinc-500">
                    {pr.commitSha ? `Commit ${pr.commitSha.slice(0, 8)}` : pr.status}
                    {pr.failureMessage ? ` · ${pr.failureMessage}` : ''}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge
                    variant={
                      pr.pullRequestState === 'MERGED'
                        ? 'success'
                        : pr.status === 'FAILED'
                          ? 'danger'
                          : 'info'
                    }
                  >
                    {pr.pullRequestState ?? pr.status}
                  </Badge>
                  {pr.pullRequestUrl ? (
                    <a
                      href={pr.pullRequestUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                    >
                      PR #{pr.pullRequestNumber}
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
          <p className="text-[11px] text-zinc-500">
            A merged remediation PR does not automatically mark the finding RESOLVED; run a new
            security scan to verify remediation.
          </p>
        </div>
      ) : null}

      {/* Audit History */}
      {auditQuery.data && auditQuery.data.length > 0 ? (
        <div className="flex flex-col gap-1.5 border-t border-zinc-800/80 pt-3">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-zinc-300">
            <History className="h-3.5 w-3.5 text-zinc-400" aria-hidden="true" />
            AI Remediation Audit Trail
          </div>
          <ul className="flex flex-col gap-1 text-[11px] text-zinc-400">
            {auditQuery.data.slice(0, 6).map((evt) => (
              <li key={evt.id} className="flex items-center justify-between gap-2">
                <span className="font-mono text-zinc-300">{evt.action}</span>
                <span className="text-zinc-500">{formatDateTime(evt.createdAt)}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
