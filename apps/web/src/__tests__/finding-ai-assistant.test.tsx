// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FindingCategoryValue,
  FindingConfidenceValue,
  FindingStatusValue,
  Severity,
} from '@vibeshield/types';
import { AppRoutes } from '@/App';
import { useAuthStore } from '@/stores/auth-store';
import type {
  OrganizationRole,
  PublicRemediationSuggestion,
  PublicVulnerabilityAnalysis,
} from '@/types/api';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function makeAnalysis(): PublicVulnerabilityAnalysis {
  return {
    id: 'ana-1',
    organizationId: 'org-1',
    projectId: 'proj-1',
    findingId: 'find-1',
    requestedByUserId: 'u1',
    provider: 'openai',
    model: 'gpt-4o-mini',
    plainLanguageExplanation: 'User-controlled input reaches SQL query.',
    whyItMatters: 'Allows unauthorized database access.',
    impactAndAttackScenario: 'Attacker injects SQL predicates.',
    rootCause: 'String concatenation in db.query.',
    affectedLocation: 'src/db.ts:12',
    recommendedSteps: ['Use parameterized queries.'],
    validationSteps: ['Run SQLi regression suite.'],
    confidence: 'HIGH',
    confidenceExplanation: 'Scanner evidence directly shows concatenation.',
    missingEvidence: ['Full function body not provided'],
    confirmedFacts: ['Triggered rule sql-injection'],
    aiHypotheses: ['Parameter id comes from HTTP query'],
    evidenceReferences: ['src/db.ts:12'],
    redactionApplied: true,
    createdAt: '2026-12-11T00:05:00Z',
    updatedAt: '2026-12-11T00:05:00Z',
  };
}

function makeSuggestion(
  overrides: Partial<PublicRemediationSuggestion> = {}
): PublicRemediationSuggestion {
  return {
    id: 'sug-1',
    organizationId: 'org-1',
    projectId: 'proj-1',
    findingId: 'find-1',
    analysisId: 'ana-1',
    requestedByUserId: 'u1',
    provider: 'openai',
    model: 'gpt-4o-mini',
    status: 'PENDING_REVIEW',
    patchVersion: 1,
    approvedPatchVersion: null,
    structuredPatch: {
      version: 1,
      generatedAt: '2026-12-11T00:06:00Z',
      baseRef: 'main',
      files: [
        {
          filePath: 'src/db.ts',
          operation: 'MODIFY',
          expectedBaseSha256: 'a'.repeat(64),
          originalSnippet: 'db.query("SELECT * FROM users WHERE id = " + id)',
          proposedSnippet: 'db.query("SELECT * FROM users WHERE id = $1", [id])',
          unifiedDiff:
            '--- a/src/db.ts\n+++ b/src/db.ts\n@@ -12,1 +12,1 @@\n-db.query(raw)\n+db.query($1, [id])',
          explanation: 'Parameterize SQL query',
        },
      ],
    },
    title: 'Use parameterized query',
    explanation: 'Bind user ID as a query parameter.',
    proposedChanges:
      '- db.query("SELECT * FROM users WHERE id = " + id)\n+ db.query("SELECT * FROM users WHERE id = $1", [id])',
    affectedFiles: ['src/db.ts'],
    validationInstructions: ['Run unit tests.'],
    evidenceReferences: ['src/db.ts:12'],
    missingEvidence: [],
    confidence: 'HIGH',
    confidenceExplanation: 'Direct evidence in excerpt.',
    reviewedByUserId: null,
    reviewedAt: null,
    reviewNote: null,
    createdAt: '2026-12-11T00:06:00Z',
    updatedAt: '2026-12-11T00:06:00Z',
    ...overrides,
  };
}

function createFindingsAiMockFetch(options: {
  role?: OrganizationRole;
  initialAnalysis?: PublicVulnerabilityAnalysis | null;
  initialSuggestions?: PublicRemediationSuggestion[];
  failAnalyze?: boolean;
  writeSupported?: boolean;
}) {
  const {
    role = 'MEMBER',
    initialAnalysis = null,
    initialSuggestions = [],
    failAnalyze = false,
    writeSupported = false,
  } = options;
  let savedAnalysis = initialAnalysis;
  let savedSuggestions = [...initialSuggestions];
  let savedPrs: Array<Record<string, unknown>> = [];

  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';

    if (url.endsWith('/organizations')) {
      return new Response(
        JSON.stringify({
          organizations: [
            {
              id: 'org-1',
              name: 'Acme Security',
              slug: 'acme-security',
              role,
              createdBy: 'u1',
              createdAt: '2026-12-01T00:00:00Z',
              updatedAt: '2026-12-01T00:00:00Z',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/findings/find-1/ai/analysis/latest')) {
      return new Response(JSON.stringify({ analysis: savedAnalysis }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (
      url.includes('/organizations/org-1/projects/proj-1/findings/find-1/ai/analysis') &&
      method === 'POST'
    ) {
      if (failAnalyze) {
        return new Response(
          JSON.stringify({
            error: { code: 'AI_PROVIDER_ERROR', message: 'AI provider unavailable' },
          }),
          { status: 502, headers: { 'Content-Type': 'application/json' } }
        );
      }
      savedAnalysis = makeAnalysis();
      return new Response(JSON.stringify({ analysis: savedAnalysis }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/ai/github-capability')) {
      return new Response(
        JSON.stringify({
          capability: {
            connected: true,
            writeSupported,
            grantedPermissions: writeSupported
              ? { contents: 'write', pull_requests: 'write' }
              : { contents: 'read' },
            repositoryFullName: 'acme/checkout-api',
            defaultBranch: 'main',
            installationRecordId: 'inst-1',
            reason: writeSupported
              ? 'GitHub App write permissions verified.'
              : 'GitHub App installation is currently read-only.',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/ai/pull-requests')) {
      return new Response(JSON.stringify({ pullRequests: savedPrs }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/ai/suggestions/sug-1/create-pr') && method === 'POST') {
      const pr = {
        id: 'pr-1',
        organizationId: 'org-1',
        projectId: 'proj-1',
        findingId: 'find-1',
        suggestionId: 'sug-1',
        approvedPatchVersion: 1,
        repositoryFullName: 'acme/checkout-api',
        baseBranch: 'main',
        remediationBranch: 'vibeshield/remediate-find-1-v1-sug-1',
        baseCommitSha: 'a'.repeat(40),
        commitSha: 'b'.repeat(40),
        pullRequestNumber: 42,
        pullRequestUrl: 'https://github.com/acme/checkout-api/pull/42',
        pullRequestState: 'OPEN',
        status: 'PR_OPENED',
        failureCode: null,
        failureMessage: null,
        initiatedByUserId: 'u1',
        createdAt: '2026-12-11T00:08:00Z',
        updatedAt: '2026-12-11T00:08:00Z',
      };
      savedPrs = [pr];
      return new Response(JSON.stringify({ pullRequest: pr, created: true }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/ai/audit')) {
      return new Response(
        JSON.stringify({
          events: [
            {
              id: 'evt-1',
              organizationId: 'org-1',
              projectId: 'proj-1',
              findingId: 'find-1',
              actorUserId: 'u1',
              action: 'SUGGESTION_GENERATED',
              metadata: { patchVersion: 1 },
              createdAt: '2026-12-11T00:06:00Z',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/ai/suggestions/sug-1/preview')) {
      const sug = savedSuggestions[0] ?? makeSuggestion();
      return new Response(
        JSON.stringify({
          preview: {
            suggestion: sug,
            applicationCapability: {
              supported: false,
              mode: 'UNAVAILABLE',
              reason:
                'Automated patch application is unavailable: GitHub App tokens are strictly read-only.',
            },
            validation: {
              patchStructureValid: true,
              baseHashPresent: true,
              errors: [],
              warnings: [],
              performedChecks: ['Relative path safety validation'],
              notPerformedChecks: ['Live repository base-content hash verification'],
            },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (
      url.includes(
        '/organizations/org-1/projects/proj-1/findings/find-1/ai/suggestions/sug-1/decision'
      ) &&
      method === 'POST'
    ) {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        decision: 'APPROVED' | 'REJECTED';
        patchVersion: number;
        note?: string;
      };
      savedSuggestions = savedSuggestions.map((s) =>
        s.id === 'sug-1'
          ? {
              ...s,
              status: body.decision,
              approvedPatchVersion: body.decision === 'APPROVED' ? body.patchVersion : null,
              reviewNote: body.note ?? null,
              reviewedByUserId: 'u1',
              reviewedAt: '2026-12-11T00:07:00Z',
            }
          : s
      );
      return new Response(JSON.stringify({ suggestion: savedSuggestions[0] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (
      url.includes('/organizations/org-1/projects/proj-1/findings/find-1/ai/suggestions') &&
      method === 'POST'
    ) {
      const created = makeSuggestion();
      savedSuggestions = [created, ...savedSuggestions];
      return new Response(JSON.stringify({ suggestion: created }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (
      url.includes('/organizations/org-1/projects/proj-1/findings/find-1/ai/suggestions') &&
      method === 'GET'
    ) {
      return new Response(JSON.stringify({ suggestions: savedSuggestions }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/projects/proj-1/findings')) {
      return new Response(
        JSON.stringify({
          findings: [
            {
              id: 'find-1',
              organizationId: 'org-1',
              projectId: 'proj-1',
              fingerprint: 'a'.repeat(64),
              scannerName: 'semgrep',
              scannerVersion: '1.99.0',
              ruleId: 'sql-injection',
              category: FindingCategoryValue.SAST,
              severity: Severity.CRITICAL,
              confidence: FindingConfidenceValue.HIGH,
              status: FindingStatusValue.OPEN,
              branchKey: 'main',
              title: 'SQL Injection',
              description: 'Unsanitized input reaches SQL query.',
              cweIds: ['CWE-89'],
              cveIds: [],
              references: [],
              location: {
                filePath: 'src/db.ts',
                startLine: 12,
                endLine: 14,
                startColumn: 1,
                endColumn: 40,
              },
              evidence: {
                redactedExcerpt: 'db.query(userInput)',
                digestSha256: 'b'.repeat(64),
              },
              firstDetectedScanId: 'scan-1',
              lastDetectedScanId: 'scan-1',
              firstDetectedAt: '2026-12-11T00:00:00Z',
              lastDetectedAt: '2026-12-11T00:00:00Z',
              resolvedAt: null,
              createdAt: '2026-12-11T00:00:00Z',
              updatedAt: '2026-12-11T00:00:00Z',
            },
          ],
          pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects')) {
      return new Response(
        JSON.stringify({
          projects: [
            {
              id: 'proj-1',
              organizationId: 'org-1',
              name: 'Checkout API',
              slug: 'checkout-api',
              description: 'Payments',
              createdBy: 'u1',
              archivedAt: null,
              createdAt: '2026-12-01T00:00:00Z',
              updatedAt: '2026-12-01T00:00:00Z',
            },
          ],
          pagination: { page: 1, limit: 50, total: 1, totalPages: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    return new Response(JSON.stringify({ message: `Unhandled URL: ${url}` }), { status: 404 });
  });
}

function renderFindings() {
  useAuthStore
    .getState()
    .setSession(
      { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
      'in-memory-token'
    );
  useAuthStore.getState().setSelectedOrganizationId('org-1');
  useAuthStore.getState().setSelectedProjectId('proj-1');

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/findings']}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('AI-Assisted Vulnerability Analysis & Remediation UI (Task 109)', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('runs AI analysis, generates review-only suggestion, and approves without marking finding RESOLVED', async () => {
    vi.stubGlobal('fetch', createFindingsAiMockFetch({ role: 'MEMBER' }));

    renderFindings();

    const findingBtn = await screen.findByRole('button', { name: /SQL Injection/i });
    fireEvent.click(findingBtn);

    expect(
      await screen.findByText(/AI-generated outputs are unverified and review-only/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Analyze Finding/i }));

    expect(
      await screen.findByText(/User-controlled input reaches SQL query\./i)
    ).toBeInTheDocument();
    expect(screen.getByText(/Full function body not provided/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Suggest Remediation/i }));

    expect(
      await screen.findByText(/Proposed Changes \(Review-Only — Not Applied\)/i)
    ).toBeInTheDocument();
    expect(screen.getAllByText('PENDING_REVIEW').length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: /Preview Patch v1/i }));
    expect(
      await screen.findByText(/AI-Generated Patch Preview \(Unverified · Patch v1\)/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/MODIFY: src\/db\.ts/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Patch Application Status: Unavailable \(Read-Only Integration\)/i)
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Suggestion review note/i), {
      target: { value: 'Looks good for manual PR' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Approve Patch v1/i }));

    await waitFor(() => {
      expect(screen.getAllByText('APPROVED').length).toBeGreaterThan(0);
    });
    expect(screen.getByText(/AI Remediation Audit Trail/i)).toBeInTheDocument();
    // Finding itself remains OPEN
    expect(screen.getAllByText('OPEN').length).toBeGreaterThan(0);
  });

  it('shows provider failure state cleanly', async () => {
    vi.stubGlobal('fetch', createFindingsAiMockFetch({ role: 'MEMBER', failAnalyze: true }));

    renderFindings();
    fireEvent.click(await screen.findByRole('button', { name: /SQL Injection/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Analyze Finding/i }));

    expect(await screen.findByText(/AI provider unavailable/i)).toBeInTheDocument();
  });

  it('hides AI mutation and approval controls for VIEWER while showing saved read-only results', async () => {
    vi.stubGlobal(
      'fetch',
      createFindingsAiMockFetch({
        role: 'VIEWER',
        initialAnalysis: makeAnalysis(),
        initialSuggestions: [makeSuggestion()],
      })
    );

    renderFindings();
    fireEvent.click(await screen.findByRole('button', { name: /SQL Injection/i }));

    expect(
      await screen.findByText(/User-controlled input reaches SQL query\./i)
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Analyze Finding/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Suggest Remediation/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Approve Suggestion/i })).not.toBeInTheDocument();
  });

  it('shows read-only warning when GitHub write permissions are absent and creates PR when write-enabled and confirmed', async () => {
    vi.stubGlobal(
      'fetch',
      createFindingsAiMockFetch({
        role: 'MEMBER',
        writeSupported: false,
        initialSuggestions: [makeSuggestion({ status: 'APPROVED', approvedPatchVersion: 1 })],
      })
    );

    renderFindings();
    fireEvent.click(await screen.findByRole('button', { name: /SQL Injection/i }));
    expect(
      await screen.findByText(/GitHub App installation is currently read-only\./i)
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Create Remediation PR/i })
    ).not.toBeInTheDocument();

    cleanup();
    vi.stubGlobal(
      'fetch',
      createFindingsAiMockFetch({
        role: 'MEMBER',
        writeSupported: true,
        initialSuggestions: [makeSuggestion({ status: 'APPROVED', approvedPatchVersion: 1 })],
      })
    );

    renderFindings();
    fireEvent.click(await screen.findByRole('button', { name: /SQL Injection/i }));
    const createBtn = await screen.findByRole('button', { name: /Create Remediation PR/i });
    expect(createBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('checkbox'));
    expect(createBtn).toBeEnabled();
    fireEvent.click(createBtn);

    expect(await screen.findByText(/PR #42/i)).toBeInTheDocument();
    expect(screen.getByText(/vibeshield\/remediate-find-1-v1-sug-1 → main/i)).toBeInTheDocument();
    expect(screen.getAllByText('OPEN').length).toBeGreaterThan(0);
  });
});
