import * as React from 'react';
import { AlertTriangle, Inbox, Loader2 } from 'lucide-react';
import {
  FindingStatusValue,
  ScanLifecycleStatusValue,
  Severity,
  type FindingStatus,
  type ScanLifecycleStatus,
} from '@vibeshield/types';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export function LoadingState({ label = 'Loading...' }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex min-h-[140px] flex-col items-center justify-center gap-2 rounded-lg border border-zinc-800/80 bg-zinc-900/30 p-6 text-sm text-zinc-400"
    >
      <Loader2 className="h-5 w-5 animate-spin text-emerald-400" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex min-h-[160px] flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-zinc-800 bg-zinc-900/20 p-6 text-center">
      <Inbox className="h-6 w-6 text-zinc-500" aria-hidden="true" />
      <h3 className="text-sm font-medium text-zinc-200">{title}</h3>
      <p className="max-w-md text-xs text-zinc-400">{description}</p>
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  title = 'Unable to load data',
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-col items-start justify-between gap-3 rounded-lg border border-red-500/30 bg-red-950/20 p-4 sm:flex-row sm:items-center"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
        <div>
          <h3 className="text-sm font-medium text-red-200">{title}</h3>
          <p className="text-xs text-red-300/90">{message}</p>
        </div>
      </div>
      {onRetry ? (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  switch (severity) {
    case Severity.CRITICAL:
      return <Badge variant="danger">CRITICAL</Badge>;
    case Severity.HIGH:
      return <Badge variant="warning">HIGH</Badge>;
    case Severity.MEDIUM:
      return <Badge variant="info">MEDIUM</Badge>;
    case Severity.LOW:
      return <Badge variant="neutral">LOW</Badge>;
    default:
      return <Badge variant="neutral">INFO</Badge>;
  }
}

export function ScanStatusBadge({ status }: { status: ScanLifecycleStatus }) {
  switch (status) {
    case ScanLifecycleStatusValue.COMPLETED:
      return <Badge variant="success">COMPLETED</Badge>;
    case ScanLifecycleStatusValue.IN_PROGRESS:
    case ScanLifecycleStatusValue.ACQUIRING:
    case ScanLifecycleStatusValue.QUEUED:
    case ScanLifecycleStatusValue.PREPARED:
      return <Badge variant="info">{status}</Badge>;
    case ScanLifecycleStatusValue.FAILED:
      return <Badge variant="danger">FAILED</Badge>;
    case ScanLifecycleStatusValue.CANCELLED:
      return <Badge variant="warning">CANCELLED</Badge>;
    default:
      return <Badge variant="neutral">{status}</Badge>;
  }
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  switch (status) {
    case FindingStatusValue.OPEN:
      return <Badge variant="danger">OPEN</Badge>;
    case FindingStatusValue.RESOLVED:
      return <Badge variant="success">RESOLVED</Badge>;
    case FindingStatusValue.DISMISSED:
      return <Badge variant="neutral">DISMISSED</Badge>;
    case FindingStatusValue.FALSE_POSITIVE:
      return <Badge variant="warning">FALSE POSITIVE</Badge>;
    default:
      return <Badge variant="neutral">{status}</Badge>;
  }
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class AppErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || 'An unexpected rendering error occurred.',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-zinc-950 p-6">
          <div className="w-full max-w-md">
            <ErrorState
              title="Application error"
              message={this.state.message}
              onRetry={() => this.setState({ hasError: false, message: '' })}
            />
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
