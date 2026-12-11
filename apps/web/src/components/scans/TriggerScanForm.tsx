import * as React from 'react';
import { GitBranch, Play } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ErrorState } from '@/components/ui/state-panels';
import { useProjectRepositoryQuery, useTriggerScanMutation } from '@/hooks/use-security-queries';
import { ApiClientError } from '@/lib/api-client';
import type { PublicScanRecord } from '@/types/api';

const UNSAFE_REF_CHARS_REGEX = /[\s~^:?*[\\]|\.\.|^\/|\/$|\.lock$/;

export function isValidRequestedGitRef(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length >= 1 && trimmed.length <= 255 && !UNSAFE_REF_CHARS_REGEX.test(trimmed);
}

export interface TriggerScanFormProps {
  organizationId: string;
  projectId: string;
  onScanCreated?: (scan: PublicScanRecord) => void;
  compact?: boolean;
}

export function TriggerScanForm({
  organizationId,
  projectId,
  onScanCreated,
  compact = false,
}: TriggerScanFormProps) {
  const repoQuery = useProjectRepositoryQuery(organizationId, projectId);
  const triggerMutation = useTriggerScanMutation(organizationId, projectId);

  const repository = repoQuery.data ?? null;
  const [requestedRef, setRequestedRef] = React.useState('main');
  const [refTouched, setRefTouched] = React.useState(false);
  const [validationError, setValidationError] = React.useState<string | null>(null);
  const [apiError, setApiError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!refTouched && repository?.defaultBranch) {
      setRequestedRef(repository.defaultBranch);
    }
  }, [refTouched, repository?.defaultBranch]);

  const canRun =
    Boolean(repository) &&
    repository?.repositoryAccessState === 'CONNECTED' &&
    !triggerMutation.isPending;

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (triggerMutation.isPending) return;

    setValidationError(null);
    setApiError(null);

    const trimmed = requestedRef.trim();
    if (!isValidRequestedGitRef(trimmed)) {
      setValidationError(
        'Enter a valid branch or Git ref (1–255 chars, no spaces, "..", or leading/trailing "/").'
      );
      return;
    }

    if (!repository || repository.repositoryAccessState !== 'CONNECTED') {
      setValidationError('Connect an accessible GitHub repository before running a scan.');
      return;
    }

    try {
      const scan = await triggerMutation.mutateAsync(trimmed);
      onScanCreated?.(scan);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setApiError(err.message);
      } else {
        setApiError('Failed to queue security scan.');
      }
    }
  };

  return (
    <div className="flex flex-col gap-2">
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className={
          compact
            ? 'flex flex-wrap items-center gap-2'
            : 'flex flex-col gap-3 sm:flex-row sm:items-end'
        }
      >
        <div className="flex flex-col gap-1">
          {!compact ? (
            <label htmlFor="scan-git-ref" className="text-xs font-medium text-zinc-300">
              Branch or Git Reference
            </label>
          ) : null}
          <div className="flex items-center gap-2">
            <Input
              id="scan-git-ref"
              aria-label="Branch or git ref"
              value={requestedRef}
              onChange={(e) => {
                setRefTouched(true);
                setRequestedRef(e.target.value);
                setValidationError(null);
              }}
              placeholder={repository?.defaultBranch ?? 'main'}
              className={compact ? 'h-8 w-36 text-xs' : 'h-9 w-48 text-xs'}
              disabled={triggerMutation.isPending}
            />
            <Button
              type="submit"
              size={compact ? 'sm' : 'md'}
              disabled={!canRun || repoQuery.isLoading}
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {triggerMutation.isPending ? 'Queueing...' : 'Run Scan'}
            </Button>
          </div>
          {!compact && repository ? (
            <span className="inline-flex items-center gap-1.5 text-[11px] text-zinc-400">
              <GitBranch className="h-3 w-3 text-zinc-500" aria-hidden="true" />
              {repository.fullName} (default: {repository.defaultBranch})
            </span>
          ) : !compact && !repoQuery.isLoading && !repository ? (
            <span className="text-[11px] text-amber-300">
              No GitHub repository connected to this project.
            </span>
          ) : null}
        </div>
      </form>

      {validationError ? <p className="text-[11px] text-red-400">{validationError}</p> : null}
      {apiError ? <ErrorState title="Scan initiation failed" message={apiError} /> : null}
    </div>
  );
}
