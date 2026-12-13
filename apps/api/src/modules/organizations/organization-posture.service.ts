import {
  FINDING_CATEGORIES,
  FindingStatusValue,
  isTerminalScanLifecycleStatus,
  ScanLifecycleStatusValue,
  Severity,
  type FindingCategory,
  type ScanFailureCode,
  type ScanFindingSummary,
  type ScanLifecycleStatus,
  type ScanTriggerSource,
} from '@vibeshield/types';
import {
  getEffectiveConnectionStatus,
  InstallationAvailabilityValue,
  isValidObjectId,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  RepositoryAccessStateValue,
  ScanModel,
  toObjectId,
  VulnerabilityFindingModel,
  type EffectiveConnectionStatus,
} from '@vibeshield/database';
import { OrganizationError } from './organization.types.js';

export const MAX_POSTURE_PROJECTS = 50;
export const RECENT_SCANS_LIMIT = 10;
export const OUTDATED_SCAN_THRESHOLD_DAYS = 14;

export type OrganizationRiskLevel = 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW' | 'CLEAN';

export interface OrganizationRecentScan {
  id: string;
  projectId: string;
  projectName: string;
  projectSlug: string;
  requestedRef: string;
  resolvedCommitSha: string | null;
  triggerSource: ScanTriggerSource;
  status: ScanLifecycleStatus;
  queuedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  failedAt: string | null;
  cancelledAt: string | null;
  failureCode: ScanFailureCode | null;
  findingSummary: ScanFindingSummary | null;
}

export interface OrganizationProjectLatestScan {
  id: string;
  status: ScanLifecycleStatus;
  requestedRef: string;
  triggerSource: ScanTriggerSource;
  queuedAt: string;
  completedAt: string | null;
  failedAt: string | null;
  cancelledAt: string | null;
  failureCode: ScanFailureCode | null;
}

export interface OrganizationProjectPosture {
  projectId: string;
  name: string;
  slug: string;
  repositoryFullName: string | null;
  effectiveConnectionStatus: EffectiveConnectionStatus | null;
  latestScan: OrganizationProjectLatestScan | null;
  isScanOutdated: boolean;
  openFindings: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

export interface OrganizationSecurityPosture {
  organizationId: string;
  generatedAt: string;
  limits: {
    maxProjectsEvaluated: number;
    recentScansLimit: number;
    outdatedScanThresholdDays: number;
    projectsTruncated: boolean;
  };
  summary: {
    totalActiveProjects: number;
    connectedRepositoriesCount: number;
    scannedProjectsCount: number;
    totalOpenFindings: number;
    criticalAndHighOpen: number;
    riskLevel: OrganizationRiskLevel;
  };
  openFindingsBySeverity: Record<Severity, number>;
  openFindingsByCategory: Record<FindingCategory, number>;
  scanHealth: {
    latestScan: OrganizationRecentScan | null;
    projectsWithFailedLatestScan: number;
    projectsWithOutdatedScan: number;
    projectsWithNoScans: number;
  };
  projects: OrganizationProjectPosture[];
  recentScans: OrganizationRecentScan[];
}

export interface SecurityPostureService {
  getOrganizationSecurityPosture(organizationId: string): Promise<OrganizationSecurityPosture>;
}

function deriveRiskLevel(bySeverity: Record<Severity, number>): OrganizationRiskLevel {
  if (bySeverity[Severity.CRITICAL] > 0) return 'CRITICAL';
  if (bySeverity[Severity.HIGH] > 0) return 'HIGH';
  if (bySeverity[Severity.MEDIUM] > 0) return 'MODERATE';
  if (bySeverity[Severity.LOW] > 0 || bySeverity[Severity.INFO] > 0) return 'LOW';
  return 'CLEAN';
}

function getScanReferenceDate(scan: {
  completedAt?: Date | null;
  failedAt?: Date | null;
  cancelledAt?: Date | null;
  queuedAt: Date;
}): Date {
  return scan.completedAt ?? scan.failedAt ?? scan.cancelledAt ?? scan.queuedAt;
}

export function isProjectScanOutdated(
  latestScan: {
    status: ScanLifecycleStatus;
    completedAt?: Date | null;
    failedAt?: Date | null;
    cancelledAt?: Date | null;
    queuedAt: Date;
  } | null,
  cutoffDate: Date
): boolean {
  if (!latestScan) return true;
  if (!isTerminalScanLifecycleStatus(latestScan.status)) return false;
  return getScanReferenceDate(latestScan).getTime() < cutoffDate.getTime();
}

export function createOrganizationPostureService(): SecurityPostureService {
  return {
    async getOrganizationSecurityPosture(
      organizationId: string
    ): Promise<OrganizationSecurityPosture> {
      if (!isValidObjectId(organizationId)) {
        throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
      }

      const orgObjectId = toObjectId(organizationId);
      const now = new Date();
      const outdatedCutoff = new Date(
        now.getTime() - OUTDATED_SCAN_THRESHOLD_DAYS * 24 * 60 * 60 * 1000
      );

      const [projectStatsAgg, activeProjects, findingFacetResult, recentScanDocs] =
        await Promise.all([
          ProjectModel.aggregate<{
            totalActiveProjects: number;
            connectedRepositoriesCount: number;
            scannedProjectsCount: number;
            projectsWithNoScans: number;
            projectsWithFailedLatestScan: number;
            projectsWithOutdatedScan: number;
          }>([
            { $match: { organizationId: orgObjectId, archivedAt: null } },
            {
              $lookup: {
                from: ProjectRepositoryConnectionModel.collection.name,
                let: { pid: '$_id' },
                pipeline: [
                  {
                    $match: {
                      $expr: {
                        $and: [
                          { $eq: ['$organizationId', orgObjectId] },
                          { $eq: ['$projectId', '$$pid'] },
                          { $eq: ['$isActive', true] },
                          { $eq: ['$repositoryAccessState', RepositoryAccessStateValue.CONNECTED] },
                          {
                            $eq: [
                              '$installationAvailability',
                              InstallationAvailabilityValue.ACTIVE,
                            ],
                          },
                        ],
                      },
                    },
                  },
                  { $limit: 1 },
                  { $project: { _id: 1 } },
                ],
                as: 'activeConn',
              },
            },
            {
              $lookup: {
                from: ScanModel.collection.name,
                let: { pid: '$_id' },
                pipeline: [
                  {
                    $match: {
                      $expr: {
                        $and: [
                          { $eq: ['$organizationId', orgObjectId] },
                          { $eq: ['$projectId', '$$pid'] },
                        ],
                      },
                    },
                  },
                  { $sort: { queuedAt: -1, _id: -1 } },
                  { $limit: 1 },
                  {
                    $project: {
                      status: 1,
                      queuedAt: 1,
                      completedAt: 1,
                      failedAt: 1,
                      cancelledAt: 1,
                    },
                  },
                ],
                as: 'latestScanArr',
              },
            },
            {
              $project: {
                hasConnectedRepo: { $gt: [{ $size: '$activeConn' }, 0] },
                latestScan: {
                  $ifNull: [{ $arrayElemAt: ['$latestScanArr', 0] }, null],
                },
              },
            },
            {
              $project: {
                hasConnectedRepo: 1,
                hasScan: { $ne: ['$latestScan', null] },
                isFailed: {
                  $eq: ['$latestScan.status', ScanLifecycleStatusValue.FAILED],
                },
                isOutdated: {
                  $cond: [
                    { $eq: ['$latestScan', null] },
                    true,
                    {
                      $and: [
                        {
                          $in: [
                            '$latestScan.status',
                            [
                              ScanLifecycleStatusValue.PREPARED,
                              ScanLifecycleStatusValue.COMPLETED,
                              ScanLifecycleStatusValue.FAILED,
                              ScanLifecycleStatusValue.CANCELLED,
                            ],
                          ],
                        },
                        {
                          $lt: [
                            {
                              $ifNull: [
                                '$latestScan.completedAt',
                                {
                                  $ifNull: [
                                    '$latestScan.failedAt',
                                    {
                                      $ifNull: ['$latestScan.cancelledAt', '$latestScan.queuedAt'],
                                    },
                                  ],
                                },
                              ],
                            },
                            outdatedCutoff,
                          ],
                        },
                      ],
                    },
                  ],
                },
              },
            },
            {
              $group: {
                _id: null,
                totalActiveProjects: { $sum: 1 },
                connectedRepositoriesCount: { $sum: { $cond: ['$hasConnectedRepo', 1, 0] } },
                scannedProjectsCount: { $sum: { $cond: ['$hasScan', 1, 0] } },
                projectsWithNoScans: { $sum: { $cond: ['$hasScan', 0, 1] } },
                projectsWithFailedLatestScan: { $sum: { $cond: ['$isFailed', 1, 0] } },
                projectsWithOutdatedScan: { $sum: { $cond: ['$isOutdated', 1, 0] } },
              },
            },
          ]),

          ProjectModel.find({ organizationId: orgObjectId, archivedAt: null })
            .sort({ createdAt: -1, _id: -1 })
            .limit(MAX_POSTURE_PROJECTS)
            .select('_id name slug')
            .lean(),

          VulnerabilityFindingModel.aggregate<{
            bySeverity: Array<{ _id: Severity; count: number }>;
            byCategory: Array<{ _id: FindingCategory; count: number }>;
            byProject: Array<{
              _id: unknown;
              total: number;
              critical: number;
              high: number;
              medium: number;
              low: number;
              info: number;
            }>;
          }>([
            { $match: { organizationId: orgObjectId, status: FindingStatusValue.OPEN } },
            {
              $facet: {
                bySeverity: [{ $group: { _id: '$severity', count: { $sum: 1 } } }],
                byCategory: [{ $group: { _id: '$category', count: { $sum: 1 } } }],
                byProject: [
                  {
                    $group: {
                      _id: '$projectId',
                      total: { $sum: 1 },
                      critical: {
                        $sum: { $cond: [{ $eq: ['$severity', Severity.CRITICAL] }, 1, 0] },
                      },
                      high: { $sum: { $cond: [{ $eq: ['$severity', Severity.HIGH] }, 1, 0] } },
                      medium: { $sum: { $cond: [{ $eq: ['$severity', Severity.MEDIUM] }, 1, 0] } },
                      low: { $sum: { $cond: [{ $eq: ['$severity', Severity.LOW] }, 1, 0] } },
                      info: { $sum: { $cond: [{ $eq: ['$severity', Severity.INFO] }, 1, 0] } },
                    },
                  },
                ],
              },
            },
          ]),

          ScanModel.find({ organizationId: orgObjectId })
            .sort({ queuedAt: -1, _id: -1 })
            .limit(RECENT_SCANS_LIMIT)
            .select(
              '_id projectId requestedRef resolvedCommitSha triggerSource status queuedAt startedAt completedAt failedAt cancelledAt failureCode findingSummary'
            )
            .lean(),
        ]);

      const stats = projectStatsAgg[0] ?? {
        totalActiveProjects: 0,
        connectedRepositoriesCount: 0,
        scannedProjectsCount: 0,
        projectsWithNoScans: 0,
        projectsWithFailedLatestScan: 0,
        projectsWithOutdatedScan: 0,
      };

      const activeProjectObjectIds = activeProjects.map((p) => p._id);

      const [activeConnections, perProjectLatestScans] =
        activeProjectObjectIds.length > 0
          ? await Promise.all([
              ProjectRepositoryConnectionModel.find({
                organizationId: orgObjectId,
                projectId: { $in: activeProjectObjectIds },
                isActive: true,
              })
                .select('projectId fullName repositoryAccessState installationAvailability')
                .lean(),
              ScanModel.aggregate<{
                _id: unknown;
                latestScan: {
                  id: unknown;
                  status: ScanLifecycleStatus;
                  requestedRef: string;
                  triggerSource: ScanTriggerSource;
                  queuedAt: Date;
                  completedAt: Date | null;
                  failedAt: Date | null;
                  cancelledAt: Date | null;
                  failureCode: ScanFailureCode | null;
                };
              }>([
                {
                  $match: {
                    organizationId: orgObjectId,
                    projectId: { $in: activeProjectObjectIds },
                  },
                },
                { $sort: { queuedAt: -1, _id: -1 } },
                {
                  $group: {
                    _id: '$projectId',
                    latestScan: {
                      $first: {
                        id: '$_id',
                        status: '$status',
                        requestedRef: '$requestedRef',
                        triggerSource: '$triggerSource',
                        queuedAt: '$queuedAt',
                        completedAt: '$completedAt',
                        failedAt: '$failedAt',
                        cancelledAt: '$cancelledAt',
                        failureCode: '$failureCode',
                      },
                    },
                  },
                },
              ]),
            ])
          : [[], []];

      const openFindingsBySeverity: Record<Severity, number> = {
        [Severity.CRITICAL]: 0,
        [Severity.HIGH]: 0,
        [Severity.MEDIUM]: 0,
        [Severity.LOW]: 0,
        [Severity.INFO]: 0,
      };
      const openFindingsByCategory: Record<FindingCategory, number> = {
        SAST: 0,
        SECRET: 0,
        SCA: 0,
        IAC: 0,
      };

      const facet = findingFacetResult[0];
      if (facet) {
        for (const row of facet.bySeverity) {
          if (row._id in openFindingsBySeverity) {
            openFindingsBySeverity[row._id] = row.count;
          }
        }
        for (const row of facet.byCategory) {
          if ((FINDING_CATEGORIES as readonly string[]).includes(row._id)) {
            openFindingsByCategory[row._id] = row.count;
          }
        }
      }

      const totalOpenFindings = Object.values(openFindingsBySeverity).reduce((a, b) => a + b, 0);
      const criticalAndHighOpen =
        openFindingsBySeverity[Severity.CRITICAL] + openFindingsBySeverity[Severity.HIGH];

      const findingsByProjectMap = new Map(
        (facet?.byProject ?? []).map((row) => [String(row._id), row])
      );
      const connectionByProjectMap = new Map(
        activeConnections.map((conn) => [String(conn.projectId), conn])
      );
      const latestScanByProjectMap = new Map(
        perProjectLatestScans.map((row) => [String(row._id), row.latestScan])
      );

      const projectNameMap = new Map<string, { name: string; slug: string }>(
        activeProjects.map((p) => [String(p._id), { name: p.name, slug: p.slug }])
      );

      const missingRecentProjectIds = recentScanDocs
        .map((s) => String(s.projectId))
        .filter((pid) => !projectNameMap.has(pid));

      if (missingRecentProjectIds.length > 0) {
        const extraProjects = await ProjectModel.find({
          organizationId: orgObjectId,
          _id: { $in: missingRecentProjectIds.map(toObjectId) },
        })
          .select('_id name slug')
          .lean();
        for (const p of extraProjects) {
          projectNameMap.set(String(p._id), { name: p.name, slug: p.slug });
        }
      }

      const projects: OrganizationProjectPosture[] = activeProjects.map((project) => {
        const pid = String(project._id);
        const conn = connectionByProjectMap.get(pid);
        const latest = latestScanByProjectMap.get(pid) ?? null;
        const findingCounts = findingsByProjectMap.get(pid);

        return {
          projectId: pid,
          name: project.name,
          slug: project.slug,
          repositoryFullName: conn?.fullName ?? null,
          effectiveConnectionStatus: conn
            ? getEffectiveConnectionStatus({
                repositoryAccessState: conn.repositoryAccessState,
                installationAvailability: conn.installationAvailability,
              })
            : null,
          latestScan: latest
            ? {
                id: String(latest.id),
                status: latest.status,
                requestedRef: latest.requestedRef,
                triggerSource: latest.triggerSource,
                queuedAt: latest.queuedAt.toISOString(),
                completedAt: latest.completedAt ? latest.completedAt.toISOString() : null,
                failedAt: latest.failedAt ? latest.failedAt.toISOString() : null,
                cancelledAt: latest.cancelledAt ? latest.cancelledAt.toISOString() : null,
                failureCode: latest.failureCode ?? null,
              }
            : null,
          isScanOutdated: isProjectScanOutdated(latest, outdatedCutoff),
          openFindings: {
            total: findingCounts?.total ?? 0,
            critical: findingCounts?.critical ?? 0,
            high: findingCounts?.high ?? 0,
            medium: findingCounts?.medium ?? 0,
            low: findingCounts?.low ?? 0,
            info: findingCounts?.info ?? 0,
          },
        };
      });

      const recentScans: OrganizationRecentScan[] = recentScanDocs.map((scan) => {
        const pid = String(scan.projectId);
        const projMeta = projectNameMap.get(pid);
        return {
          id: String(scan._id),
          projectId: pid,
          projectName: projMeta?.name ?? 'Unknown Project',
          projectSlug: projMeta?.slug ?? pid,
          requestedRef: scan.requestedRef,
          resolvedCommitSha: scan.resolvedCommitSha ?? null,
          triggerSource: scan.triggerSource,
          status: scan.status,
          queuedAt: scan.queuedAt.toISOString(),
          startedAt: scan.startedAt ? scan.startedAt.toISOString() : null,
          completedAt: scan.completedAt ? scan.completedAt.toISOString() : null,
          failedAt: scan.failedAt ? scan.failedAt.toISOString() : null,
          cancelledAt: scan.cancelledAt ? scan.cancelledAt.toISOString() : null,
          failureCode: scan.failureCode ?? null,
          findingSummary: scan.findingSummary ?? null,
        };
      });

      return {
        organizationId,
        generatedAt: now.toISOString(),
        limits: {
          maxProjectsEvaluated: MAX_POSTURE_PROJECTS,
          recentScansLimit: RECENT_SCANS_LIMIT,
          outdatedScanThresholdDays: OUTDATED_SCAN_THRESHOLD_DAYS,
          projectsTruncated: stats.totalActiveProjects > MAX_POSTURE_PROJECTS,
        },
        summary: {
          totalActiveProjects: stats.totalActiveProjects,
          connectedRepositoriesCount: stats.connectedRepositoriesCount,
          scannedProjectsCount: stats.scannedProjectsCount,
          totalOpenFindings,
          criticalAndHighOpen,
          riskLevel: deriveRiskLevel(openFindingsBySeverity),
        },
        openFindingsBySeverity,
        openFindingsByCategory,
        scanHealth: {
          latestScan: recentScans[0] ?? null,
          projectsWithFailedLatestScan: stats.projectsWithFailedLatestScan,
          projectsWithOutdatedScan: stats.projectsWithOutdatedScan,
          projectsWithNoScans: stats.projectsWithNoScans,
        },
        projects,
        recentScans,
      };
    },
  };
}
