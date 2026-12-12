import {
  AiRemediationAuditLogModel,
  CiIntegrationTokenModel,
  CiScanMetadataModel,
  GitHubInstallationModel,
  GitHubOAuthStateModel,
  IntegrationAuditLogModel,
  NotificationDeliveryLogModel,
  NotificationDeliveryOutboxModel,
  NotificationModel,
  NotificationPreferenceModel,
  NotificationWebhookModel,
  OrganizationAuditLogModel,
  OrganizationInvitationModel,
  OrganizationMembershipModel,
  OrganizationModel,
  OrganizationSecurityPolicyModel,
  PolicyAuditLogModel,
  ProjectModel,
  ProjectPolicyOverrideModel,
  ProjectRepositoryConnectionModel,
  ProjectScanScheduleModel,
  RemediationPullRequestModel,
  RemediationSuggestionModel,
  RotatedRefreshTokenModel,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  SecurityReportModel,
  SessionModel,
  UserModel,
  VulnerabilityAnalysisModel,
  VulnerabilityFindingModel,
  WebhookDeliveryModel,
} from './models/index.js';

export interface IndexSyncableModel {
  modelName: string;
  syncIndexes(): Promise<unknown>;
}

/**
 * Ordered list of all Mongoose models whose schema indexes must be present in MongoDB.
 */
export const ALL_DATABASE_MODELS: readonly IndexSyncableModel[] = [
  UserModel,
  OrganizationModel,
  OrganizationMembershipModel,
  ProjectModel,
  SessionModel,
  RotatedRefreshTokenModel,
  GitHubInstallationModel,
  GitHubOAuthStateModel,
  ProjectRepositoryConnectionModel,
  WebhookDeliveryModel,
  IntegrationAuditLogModel,
  ScanModel,
  ScanDispatchOutboxModel,
  VulnerabilityFindingModel,
  ScanFindingOccurrenceModel,
  VulnerabilityAnalysisModel,
  RemediationSuggestionModel,
  AiRemediationAuditLogModel,
  RemediationPullRequestModel,
  OrganizationInvitationModel,
  OrganizationAuditLogModel,
  OrganizationSecurityPolicyModel,
  ProjectPolicyOverrideModel,
  ProjectScanScheduleModel,
  PolicyAuditLogModel,
  NotificationModel,
  NotificationPreferenceModel,
  NotificationWebhookModel,
  NotificationDeliveryOutboxModel,
  NotificationDeliveryLogModel,
  SecurityReportModel,
  CiIntegrationTokenModel,
  CiScanMetadataModel,
];

/**
 * Synchronizes schema indexes across all registered VibeShield MongoDB models.
 * Fails loudly if any model index synchronization fails so production never runs
 * with missing unique, TTL, or partial indexes.
 */
export async function syncAllDatabaseIndexes(
  models: readonly IndexSyncableModel[] = ALL_DATABASE_MODELS
): Promise<string[]> {
  const syncedModels: string[] = [];

  for (const model of models) {
    try {
      await model.syncIndexes();
      syncedModels.push(model.modelName);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(
        `Failed to synchronize MongoDB indexes for model "${model.modelName}": ${detail}`,
        { cause: error }
      );
    }
  }

  return syncedModels;
}
