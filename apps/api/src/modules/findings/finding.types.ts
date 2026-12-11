import { HttpError } from '../../utils/http-error.js';
import type {
  PublicScanFindingOccurrenceRecord,
  PublicVulnerabilityFindingRecord,
} from '@vibeshield/database';
import type { FindingCategory, FindingStatus, Severity } from '@vibeshield/types';

/**
 * Operational error thrown by public finding API operations.
 */
export class FindingError extends HttpError {
  constructor(statusCode: number, code: string, message: string, details?: unknown) {
    super(statusCode, code, message, details);
    this.name = 'FindingError';
  }
}

export interface FindingPaginationMetadata {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface PaginatedFindingsResult {
  findings: PublicVulnerabilityFindingRecord[];
  pagination: FindingPaginationMetadata;
}

export interface PaginatedOccurrencesResult {
  occurrences: PublicScanFindingOccurrenceRecord[];
  pagination: FindingPaginationMetadata;
}

export interface ListFindingsQuery {
  page: number;
  limit: number;
  branch?: string;
  status?: FindingStatus;
  severity?: Severity;
  category?: FindingCategory;
  scannerName?: string;
}

export interface ListScanOccurrencesQuery {
  page: number;
  limit: number;
  severity?: Severity;
  category?: FindingCategory;
}

export interface UpdateFindingStatusInput {
  status: FindingStatus;
}
