import {
  AiRemediationAuditLogModel,
  findFindingByIdInOrganization,
  ProjectModel,
  RemediationSuggestionModel,
  RemediationSuggestionStatusValue,
  VulnerabilityAnalysisModel,
  type PublicVulnerabilityFindingRecord,
  type RemediationSuggestionAttributes,
  type VulnerabilityAnalysisAttributes,
} from '@vibeshield/database';
import type {
  AiRemediationStore,
  CreateAnalysisRecordInput,
  CreateSuggestionRecordInput,
  PublicRemediationSuggestion,
  PublicVulnerabilityAnalysis,
} from './ai-remediation.types.js';

function toPublicAnalysis(
  doc: VulnerabilityAnalysisAttributes & { _id: unknown }
): PublicVulnerabilityAnalysis {
  return {
    id: String(doc._id),
    organizationId: String(doc.organizationId),
    projectId: String(doc.projectId),
    findingId: String(doc.findingId),
    requestedByUserId: String(doc.requestedByUserId),
    provider: doc.provider,
    model: doc.model,
    plainLanguageExplanation: doc.plainLanguageExplanation,
    whyItMatters: doc.whyItMatters,
    impactAndAttackScenario: doc.impactAndAttackScenario,
    rootCause: doc.rootCause,
    affectedLocation: doc.affectedLocation ?? null,
    recommendedSteps: doc.recommendedSteps ?? [],
    validationSteps: doc.validationSteps ?? [],
    confidence: doc.confidence,
    confidenceExplanation: doc.confidenceExplanation,
    missingEvidence: doc.missingEvidence ?? [],
    confirmedFacts: doc.confirmedFacts ?? [],
    aiHypotheses: doc.aiHypotheses ?? [],
    evidenceReferences: doc.evidenceReferences ?? [],
    redactionApplied: doc.redactionApplied,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

function toPublicSuggestion(
  doc: RemediationSuggestionAttributes & { _id: unknown }
): PublicRemediationSuggestion {
  return {
    id: String(doc._id),
    organizationId: String(doc.organizationId),
    projectId: String(doc.projectId),
    findingId: String(doc.findingId),
    analysisId: doc.analysisId ? String(doc.analysisId) : null,
    requestedByUserId: String(doc.requestedByUserId),
    provider: doc.provider,
    model: doc.model,
    status: doc.status,
    title: doc.title,
    explanation: doc.explanation,
    proposedChanges: doc.proposedChanges ?? null,
    affectedFiles: doc.affectedFiles ?? [],
    validationInstructions: doc.validationInstructions ?? [],
    evidenceReferences: doc.evidenceReferences ?? [],
    missingEvidence: doc.missingEvidence ?? [],
    confidence: doc.confidence,
    confidenceExplanation: doc.confidenceExplanation,
    reviewedByUserId: doc.reviewedByUserId ? String(doc.reviewedByUserId) : null,
    reviewedAt: doc.reviewedAt ? doc.reviewedAt.toISOString() : null,
    reviewNote: doc.reviewNote ?? null,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

export const mongooseAiRemediationStore: AiRemediationStore = {
  async findAuthorizedFinding(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicVulnerabilityFindingRecord | null> {
    const project = await ProjectModel.findOne({ _id: projectId, organizationId })
      .select('_id')
      .lean();
    if (!project) return null;
    return await findFindingByIdInOrganization({ organizationId, projectId, findingId });
  },

  async createAnalysis(input: CreateAnalysisRecordInput): Promise<PublicVulnerabilityAnalysis> {
    const doc = await VulnerabilityAnalysisModel.create({
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
      requestedByUserId: input.requestedByUserId,
      provider: input.provider,
      model: input.model,
      plainLanguageExplanation: input.plainLanguageExplanation,
      whyItMatters: input.whyItMatters,
      impactAndAttackScenario: input.impactAndAttackScenario,
      rootCause: input.rootCause,
      affectedLocation: input.affectedLocation,
      recommendedSteps: input.recommendedSteps,
      validationSteps: input.validationSteps,
      confidence: input.confidence,
      confidenceExplanation: input.confidenceExplanation,
      missingEvidence: input.missingEvidence,
      confirmedFacts: input.confirmedFacts,
      aiHypotheses: input.aiHypotheses,
      evidenceReferences: input.evidenceReferences,
      redactionApplied: input.redactionApplied,
    });
    return toPublicAnalysis(doc.toObject());
  },

  async findLatestAnalysis(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicVulnerabilityAnalysis | null> {
    const doc = await VulnerabilityAnalysisModel.findOne({
      organizationId,
      projectId,
      findingId,
    })
      .sort({ createdAt: -1, _id: -1 })
      .lean();
    return doc ? toPublicAnalysis(doc) : null;
  },

  async createSuggestion(input: CreateSuggestionRecordInput): Promise<PublicRemediationSuggestion> {
    const doc = await RemediationSuggestionModel.create({
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
      analysisId: input.analysisId,
      requestedByUserId: input.requestedByUserId,
      provider: input.provider,
      model: input.model,
      status: RemediationSuggestionStatusValue.PENDING_REVIEW,
      title: input.title,
      explanation: input.explanation,
      proposedChanges: input.proposedChanges,
      affectedFiles: input.affectedFiles,
      validationInstructions: input.validationInstructions,
      evidenceReferences: input.evidenceReferences,
      missingEvidence: input.missingEvidence,
      confidence: input.confidence,
      confidenceExplanation: input.confidenceExplanation,
    });
    return toPublicSuggestion(doc.toObject());
  },

  async listSuggestions(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicRemediationSuggestion[]> {
    const docs = await RemediationSuggestionModel.find({
      organizationId,
      projectId,
      findingId,
    })
      .sort({ createdAt: -1, _id: -1 })
      .limit(25)
      .lean();
    return docs.map(toPublicSuggestion);
  },

  async findSuggestionById(
    organizationId: string,
    projectId: string,
    findingId: string,
    suggestionId: string
  ): Promise<PublicRemediationSuggestion | null> {
    const doc = await RemediationSuggestionModel.findOne({
      _id: suggestionId,
      organizationId,
      projectId,
      findingId,
    }).lean();
    return doc ? toPublicSuggestion(doc) : null;
  },

  async decideSuggestion(
    input
  ): Promise<PublicRemediationSuggestion | 'NOT_FOUND' | 'ALREADY_DECIDED'> {
    const updated = await RemediationSuggestionModel.findOneAndUpdate(
      {
        _id: input.suggestionId,
        organizationId: input.organizationId,
        projectId: input.projectId,
        findingId: input.findingId,
        status: RemediationSuggestionStatusValue.PENDING_REVIEW,
      },
      {
        $set: {
          status: input.decision,
          reviewedByUserId: input.reviewedByUserId,
          reviewedAt: new Date(),
          reviewNote: input.reviewNote,
        },
      },
      { new: true }
    ).lean();

    if (updated) {
      return toPublicSuggestion(updated);
    }

    const existing = await RemediationSuggestionModel.findOne({
      _id: input.suggestionId,
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
    })
      .select('_id')
      .lean();

    return existing ? 'ALREADY_DECIDED' : 'NOT_FOUND';
  },

  async recordAuditEvent(input): Promise<void> {
    await AiRemediationAuditLogModel.create({
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
      actorUserId: input.actorUserId,
      action: input.action,
      metadata: input.metadata ?? {},
      createdAt: new Date(),
    });
  },
};
