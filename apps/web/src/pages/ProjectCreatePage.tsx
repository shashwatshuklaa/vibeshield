import * as React from 'react';
import { ArrowLeft, GitBranch, Lock, Plus, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useConnectProjectRepositoryMutation,
  useCreateProjectMutation,
  useGitHubInstallationsQuery,
  useGitHubRepositoriesQuery,
  useOrganizationsQuery,
  useStartGitHubInstallationMutation,
} from '@/hooks/use-security-queries';
import { ApiClientError } from '@/lib/api-client';
import { cn } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import {
  canManageGitHubIntegrations,
  canManageProjects,
  type PublicGitHubRepository,
} from '@/types/api';

const GITHUB_OAUTH_CONTEXT_KEY = 'vibeshield_github_oauth_ctx';
const SLUG_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

function toSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

export function ProjectCreatePage() {
  const navigate = useNavigate();
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);

  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const allowCreate = canManageProjects(activeOrg?.role);
  const allowGitHub = canManageGitHubIntegrations(activeOrg?.role);

  const [name, setName] = React.useState('');
  const [slug, setSlug] = React.useState('');
  const [slugTouched, setSlugTouched] = React.useState(false);
  const [description, setDescription] = React.useState('');

  const [selectedInstallationId, setSelectedInstallationId] = React.useState('');
  const [repoSearch, setRepoSearch] = React.useState('');
  const [repoPage, setRepoPage] = React.useState(1);
  const [selectedRepo, setSelectedRepo] = React.useState<PublicGitHubRepository | null>(null);

  const [createdProjectId, setCreatedProjectId] = React.useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = React.useState<Record<string, string>>({});
  const [submitError, setSubmitError] = React.useState<string | null>(null);

  const installationsQuery = useGitHubInstallationsQuery(
    allowGitHub && activeOrg ? activeOrg.id : null
  );
  const activeInstallations = React.useMemo(
    () => (installationsQuery.data ?? []).filter((inst) => inst.status === 'ACTIVE'),
    [installationsQuery.data]
  );

  React.useEffect(() => {
    if (!selectedInstallationId && activeInstallations.length > 0) {
      setSelectedInstallationId(activeInstallations[0]!.id);
    }
  }, [activeInstallations, selectedInstallationId]);

  const reposQuery = useGitHubRepositoriesQuery(allowGitHub && activeOrg ? activeOrg.id : null, {
    installationRecordId: selectedInstallationId || undefined,
    page: repoPage,
    perPage: 20,
  });

  const startInstallMutation = useStartGitHubInstallationMutation(activeOrg?.id ?? null);
  const createProjectMutation = useCreateProjectMutation(activeOrg?.id ?? null);
  const connectRepoMutation = useConnectProjectRepositoryMutation(activeOrg?.id ?? null);

  const isSubmitting = createProjectMutation.isPending || connectRepoMutation.isPending;

  const filteredRepositories = React.useMemo(() => {
    const list = reposQuery.data?.repositories ?? [];
    const q = repoSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (repo) => repo.fullName.toLowerCase().includes(q) || repo.ownerLogin.toLowerCase().includes(q)
    );
  }, [reposQuery.data?.repositories, repoSearch]);

  const handleNameChange = (value: string) => {
    setName(value);
    if (!slugTouched) {
      setSlug(toSlug(value));
    }
  };

  const handleStartGitHubConnect = async () => {
    if (!activeOrg) return;
    setSubmitError(null);
    try {
      const result = await startInstallMutation.mutateAsync('install');
      try {
        window.sessionStorage.setItem(
          GITHUB_OAUTH_CONTEXT_KEY,
          JSON.stringify({
            organizationId: activeOrg.id,
            returnTo: '/projects/new',
          })
        );
      } catch {
        // Ignore storage errors; fallback uses activeOrg.
      }
      window.location.assign(result.authorizeUrl);
    } catch (err) {
      setSubmitError(
        err instanceof Error ? err.message : 'Unable to start GitHub App installation.'
      );
    }
  };

  const validateForm = (): boolean => {
    const errors: Record<string, string> = {};
    const trimmedName = name.trim();
    const normalizedSlug = toSlug(slug);

    if (!createdProjectId) {
      if (trimmedName.length < 2 || trimmedName.length > 120) {
        errors.name = 'Project name must be between 2 and 120 characters.';
      }
      if (normalizedSlug.length < 2 || !SLUG_REGEX.test(normalizedSlug)) {
        errors.slug = 'Slug must use lowercase letters, numbers, and single hyphens.';
      }
      if (description.trim().length > 1000) {
        errors.description = 'Description cannot exceed 1000 characters.';
      }
    }

    if (allowGitHub) {
      if (!selectedInstallationId) {
        errors.installation = 'Select or connect an active GitHub App installation.';
      }
      if (!selectedRepo) {
        errors.repository = 'Select a GitHub repository to onboard.';
      }
    }

    setFieldErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!activeOrg || isSubmitting) return;
    setSubmitError(null);

    if (!validateForm()) {
      return;
    }

    try {
      let projectId = createdProjectId;
      if (!projectId) {
        const created = await createProjectMutation.mutateAsync({
          name: name.trim(),
          slug: toSlug(slug),
          description: description.trim() ? description.trim() : null,
        });
        projectId = created.id;
        setCreatedProjectId(projectId);
      }

      if (allowGitHub && selectedInstallationId && selectedRepo) {
        await connectRepoMutation.mutateAsync({
          targetProjectId: projectId,
          installationRecordId: selectedInstallationId,
          githubRepositoryId: selectedRepo.githubRepositoryId,
        });
      }

      setSelectedProjectId(projectId);
      navigate(`/projects/${projectId}`, { replace: true });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setSubmitError(err.message);
      } else {
        setSubmitError('Failed to create project. Your entered values have been preserved.');
      }
    }
  };

  if (orgsQuery.isLoading) {
    return <LoadingState label="Loading organization context..." />;
  }

  if (!activeOrg) {
    return (
      <EmptyState
        title="No organization selected"
        description="Select an organization before creating a project."
      />
    );
  }

  if (!allowCreate) {
    return (
      <div className="flex flex-col gap-4">
        <Link
          to="/projects"
          className="inline-flex w-fit items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to Projects
        </Link>
        <ErrorState
          title="Permission required"
          message={`Your role (${activeOrg.role}) is read-only. Creating projects requires Member, Admin, or Owner access.`}
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Link
          to="/projects"
          className="inline-flex w-fit items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to Projects
        </Link>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Create Project</h1>
        <p className="text-xs text-zinc-400">
          Onboard a repository into <span className="text-zinc-200">{activeOrg.name}</span>
        </p>
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-6">
        {submitError ? (
          <ErrorState
            title={
              createdProjectId
                ? 'Project created, but repository connection failed'
                : 'Unable to create project'
            }
            message={submitError}
          />
        ) : null}

        {/* Step 1: Project Identity */}
        <Card>
          <CardHeader>
            <CardTitle>1. Project Details</CardTitle>
            <CardDescription>
              Define the tenant-scoped project identity in {activeOrg.name}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="project-name" className="text-xs font-medium text-zinc-300">
                  Project Name
                </label>
                <Input
                  id="project-name"
                  value={name}
                  disabled={Boolean(createdProjectId)}
                  onChange={(e) => handleNameChange(e.target.value)}
                  placeholder="Billing API"
                  required
                />
                {fieldErrors.name ? (
                  <p className="text-[11px] text-red-400">{fieldErrors.name}</p>
                ) : null}
              </div>

              <div className="flex flex-col gap-1.5">
                <label htmlFor="project-slug" className="text-xs font-medium text-zinc-300">
                  Project Slug
                </label>
                <Input
                  id="project-slug"
                  value={slug}
                  disabled={Boolean(createdProjectId)}
                  onChange={(e) => {
                    setSlugTouched(true);
                    setSlug(e.target.value);
                  }}
                  placeholder="billing-api"
                  required
                />
                {fieldErrors.slug ? (
                  <p className="text-[11px] text-red-400">{fieldErrors.slug}</p>
                ) : null}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="project-description" className="text-xs font-medium text-zinc-300">
                Description (optional)
              </label>
              <Input
                id="project-description"
                value={description}
                disabled={Boolean(createdProjectId)}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Core payment and invoicing service"
              />
              {fieldErrors.description ? (
                <p className="text-[11px] text-red-400">{fieldErrors.description}</p>
              ) : null}
            </div>
          </CardContent>
        </Card>

        {/* Step 2: GitHub App Installation & Repository Selection */}
        <Card>
          <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>2. GitHub Repository Onboarding</CardTitle>
              <CardDescription>
                Select an authorized GitHub App installation and target repository
              </CardDescription>
            </div>
            {allowGitHub ? (
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void installationsQuery.refetch()}
                  disabled={installationsQuery.isFetching}
                >
                  <RefreshCw
                    className={cn('h-3.5 w-3.5', installationsQuery.isFetching && 'animate-spin')}
                    aria-hidden="true"
                  />
                  Refresh
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleStartGitHubConnect()}
                  disabled={startInstallMutation.isPending}
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  Connect GitHub App
                </Button>
              </div>
            ) : null}
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {!allowGitHub ? (
              <div className="flex items-start gap-2.5 rounded-md border border-zinc-800 bg-zinc-950/60 p-3 text-xs text-zinc-400">
                <ShieldAlert
                  className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                  aria-hidden="true"
                />
                <span>
                  Your role ({activeOrg.role}) can create the project record, but linking a GitHub
                  App installation requires Admin or Owner permissions.
                </span>
              </div>
            ) : installationsQuery.isLoading ? (
              <LoadingState label="Loading GitHub App installations..." />
            ) : installationsQuery.isError ? (
              <ErrorState
                message={installationsQuery.error.message}
                onRetry={() => void installationsQuery.refetch()}
              />
            ) : activeInstallations.length === 0 ? (
              <EmptyState
                title="No active GitHub App installations"
                description="Connect a GitHub App installation to authorize repository discovery for this organization."
                action={
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void handleStartGitHubConnect()}
                    disabled={startInstallMutation.isPending}
                  >
                    Connect GitHub App
                  </Button>
                }
              />
            ) : (
              <>
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="github-installation-select"
                    className="text-xs font-medium text-zinc-300"
                  >
                    GitHub App Installation
                  </label>
                  <Select
                    id="github-installation-select"
                    value={selectedInstallationId}
                    onChange={(e) => {
                      setSelectedInstallationId(e.target.value);
                      setSelectedRepo(null);
                      setRepoPage(1);
                    }}
                  >
                    {activeInstallations.map((inst) => (
                      <option key={inst.id} value={inst.id}>
                        {inst.accountLogin} ({inst.accountType} · #{inst.githubInstallationId})
                      </option>
                    ))}
                  </Select>
                  {fieldErrors.installation ? (
                    <p className="text-[11px] text-red-400">{fieldErrors.installation}</p>
                  ) : null}
                </div>

                {/* Repository Selector */}
                <div className="flex flex-col gap-3">
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                    <span className="text-xs font-medium text-zinc-300">Select Repository</span>
                    <div className="relative">
                      <Search
                        className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500"
                        aria-hidden="true"
                      />
                      <Input
                        aria-label="Search repositories"
                        value={repoSearch}
                        onChange={(e) => setRepoSearch(e.target.value)}
                        placeholder="Filter repositories..."
                        className="h-8 w-56 pl-8 text-xs"
                      />
                    </div>
                  </div>

                  {reposQuery.isLoading ? (
                    <LoadingState label="Loading accessible repositories..." />
                  ) : reposQuery.isError ? (
                    <ErrorState
                      title="Repository discovery failed"
                      message={reposQuery.error.message}
                      onRetry={() => void reposQuery.refetch()}
                    />
                  ) : filteredRepositories.length === 0 ? (
                    <EmptyState
                      title="No accessible repositories"
                      description="No repositories were returned for this installation and filter."
                    />
                  ) : (
                    <ul
                      role="listbox"
                      aria-label="GitHub repositories"
                      className="max-h-72 divide-y divide-zinc-800/70 overflow-y-auto rounded-md border border-zinc-800 bg-zinc-950/60"
                    >
                      {filteredRepositories.map((repo) => {
                        const isSelected =
                          selectedRepo?.githubRepositoryId === repo.githubRepositoryId;
                        return (
                          <li key={repo.githubRepositoryId}>
                            <button
                              type="button"
                              role="option"
                              aria-selected={isSelected}
                              onClick={() => setSelectedRepo(repo)}
                              className={cn(
                                'flex w-full items-center justify-between gap-3 px-3 py-2.5 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500',
                                isSelected
                                  ? 'bg-emerald-500/15 text-emerald-200'
                                  : 'hover:bg-zinc-900/80 text-zinc-200'
                              )}
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2 font-medium">
                                  <GitBranch
                                    className="h-3.5 w-3.5 shrink-0 text-zinc-400"
                                    aria-hidden="true"
                                  />
                                  <span className="truncate">{repo.fullName}</span>
                                </div>
                                <div className="mt-0.5 pl-5 text-[11px] text-zinc-400">
                                  Default branch:{' '}
                                  <span className="font-mono text-zinc-300">
                                    {repo.defaultBranch}
                                  </span>
                                </div>
                              </div>
                              <div className="flex shrink-0 items-center gap-1.5">
                                {repo.isPrivate ? (
                                  <Badge variant="neutral">
                                    <Lock className="mr-1 h-2.5 w-2.5" aria-hidden="true" />
                                    Private
                                  </Badge>
                                ) : (
                                  <Badge variant="info">Public</Badge>
                                )}
                                {repo.isArchived ? <Badge variant="warning">Archived</Badge> : null}
                              </div>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}

                  {reposQuery.data && reposQuery.data.pagination.totalPages > 1 ? (
                    <div className="flex items-center justify-between text-xs text-zinc-400">
                      <span>
                        Page {reposQuery.data.pagination.page} of{' '}
                        {reposQuery.data.pagination.totalPages}
                      </span>
                      <div className="flex gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={repoPage <= 1}
                          onClick={() => setRepoPage((p) => Math.max(1, p - 1))}
                        >
                          Previous
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!reposQuery.data.pagination.hasNextPage}
                          onClick={() => setRepoPage((p) => p + 1)}
                        >
                          Next
                        </Button>
                      </div>
                    </div>
                  ) : null}

                  {fieldErrors.repository ? (
                    <p className="text-[11px] text-red-400">{fieldErrors.repository}</p>
                  ) : null}

                  {selectedRepo ? (
                    <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-200">
                      Selected <span className="font-medium">{selectedRepo.fullName}</span> ·
                      Authoritative default branch:{' '}
                      <span className="font-mono">{selectedRepo.defaultBranch}</span> (custom
                      branches can be targeted per scan).
                    </div>
                  ) : null}
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <div className="flex items-center justify-end gap-3">
          <Link
            to="/projects"
            className="inline-flex h-9 items-center rounded-md border border-zinc-800 px-4 text-sm text-zinc-300 hover:bg-zinc-900"
          >
            Cancel
          </Link>
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting
              ? createdProjectId
                ? 'Connecting repository...'
                : 'Creating project...'
              : createdProjectId
                ? 'Retry Repository Connection'
                : 'Create Project'}
          </Button>
        </div>
      </form>
    </div>
  );
}
