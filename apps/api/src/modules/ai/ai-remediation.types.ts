import type {
  AiConfidenceLevel,
  AiRemediationAuditAction,
  PublicVulnerabilityFindingRecord,
  RemediationSuggestionStatus,
  StructuredRemediationPatch,
} from '@vibeshield/database';
import { HttpError } from '../../utils/http-error.js';

export class AiRemediationError extends HttpError {
  constructor(statusCode: number, code: string, message: string, details?: unknown) {
    super(statusCode, code, message, details);
    this.name = 'AiRemediationError';
  }
}

export interface PublicVulnerabilityAnalysis {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  requestedByUserId: string;
  provider: string;
  model: string;
  plainLanguageExplanation: string;
  whyItMatters: string;
  impactAndAttackScenario: string;
  rootCause: string;
  affectedLocation: string | null;
  recommendedSteps: string[];
  validationSteps: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  missingEvidence: string[];
  confirmedFacts: string[];
  aiHypotheses: string[];
  evidenceReferences: string[];
  redactionApplied: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface PublicRemediationSuggestion {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  analysisId: string | null;
  requestedByUserId: string;
  provider: string;
  model: string;
  status: RemediationSuggestionStatus;
  patchVersion: number;
  approvedPatchVersion: number | null;
  structuredPatch: StructuredRemediationPatch | null;
  title: string;
  explanation: string;
  proposedChanges: string | null;
  affectedFiles: string[];
  validationInstructions: string[];
  evidenceReferences: string[];
  missingEvidence: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  reviewedByUserId: string | null;
  reviewedAt: string | null;
  reviewNote: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAnalysisRecordInput {
  organizationId: string;
  projectId: string;
  findingId: string;
  requestedByUserId: string;
  provider: string;
  model: string;
  plainLanguageExplanation: string;
  whyItMatters: string;
  impactAndAttackScenario: string;
  rootCause: string;
  affectedLocation: string | null;
  recommendedSteps: string[];
  validationSteps: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  missingEvidence: string[];
  confirmedFacts: string[];
  aiHypotheses: string[];
  evidenceReferences: string[];
  redactionApplied: boolean;
}

export interface PatchApplicationCapability {
  supported: boolean;
  mode: 'GITHUB_BRANCH' | 'ISOLATED_WORKSPACE' | 'UNAVAILABLE';
  reason: string;
}

export interface PatchPreviewResult {
  suggestion: PublicRemediationSuggestion;
  applicationCapability: PatchApplicationCapability;
  validation: {
    patchStructureValid: boolean;
    baseHashPresent: boolean;
    errors: string[];
    warnings: string[];
    performedChecks: string[];
    notPerformedChecks: string[];
  };
}

export interface PublicAiAuditLogEntry {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  actorUserId: string;
  action: AiRemediationAuditAction;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface CreateSuggestionRecordInput {
  organizationId: string;
  projectId: string;
  findingId: string;
  analysisId: string | null;
  requestedByUserId: string;
  provider: string;
  model: string;
  patchVersion: number;
  structuredPatch: StructuredRemediationPatch | null;
  title: string;
  explanation: string;
  proposedChanges: string | null;
  affectedFiles: string[];
  validationInstructions: string[];
  evidenceReferences: string[];
  missingEvidence: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
}

export interface AiRemediationStore {
  findAuthorizedFinding(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicVulnerabilityFindingRecord | null>;
  createAnalysis(input: CreateAnalysisRecordInput): Promise<PublicVulnerabilityAnalysis>;
  findLatestAnalysis(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicVulnerabilityAnalysis | null>;
  createSuggestion(input: CreateSuggestionRecordInput): Promise<PublicRemediationSuggestion>;
  listSuggestions(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicRemediationSuggestion[]>;
  findSuggestionById(
    organizationId: string,
    projectId: string,
    findingId: string,
    suggestionId: string
  ): Promise<PublicRemediationSuggestion | null>;
  decideSuggestion(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
    suggestionId: string;
    patchVersion: number;
    decision: 'APPROVED' | 'REJECTED';
    reviewedByUserId: string;
    reviewNote: string | null;
  }): Promise<
    PublicRemediationSuggestion | 'NOT_FOUND' | 'ALREADY_DECIDED' | 'PATCH_VERSION_MISMATCH'
  >;
  recordAuditEvent(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
    actorUserId: string;
    action: AiRemediationAuditAction;
    metadata?: Record<string, unknown>;
  }): Promise<void>;
  listAuditEvents(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicAiAuditLogEntry[]>;
}
