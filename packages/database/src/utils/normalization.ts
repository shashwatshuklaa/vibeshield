import mongoose, { Types, type Model, type Schema } from 'mongoose';
import { MAX_FINDING_BRANCH_KEY_LENGTH } from '@vibeshield/types';
import { containsPlaintextSecretPattern, hasControlCharacter } from '../models/finding-shared.js';

const REFS_HEADS_PREFIX = 'refs/heads/';
const UNSAFE_BRANCH_KEY_REGEX = /[\s~^:?*[\\]|\.\.|^\/|\/$|\.lock$/;

/**
 * Pragmatic email format pattern rejecting whitespace and requiring a domain with TLD.
 */
export const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * URL-safe lowercase slug pattern (alphanumeric segments separated by single hyphens).
 */
export const SLUG_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/**
 * Validates whether a string is a canonical 24-character hexadecimal MongoDB ObjectId.
 */
export function isValidObjectId(value: string): boolean {
  return (
    typeof value === 'string' && /^[a-fA-F0-9]{24}$/.test(value) && Types.ObjectId.isValid(value)
  );
}

/**
 * Converts a validated 24-character hex string into a Mongoose ObjectId.
 */
export function toObjectId(value: string): Types.ObjectId {
  return new Types.ObjectId(value);
}

/**
 * Normalizes an email address for canonical storage and uniqueness matching.
 * Non-string inputs are returned unchanged so Mongoose validation/casting handles them cleanly.
 */
export function normalizeEmail(value: string): string;
export function normalizeEmail(value: unknown): unknown;
export function normalizeEmail(value: unknown): unknown {
  if (typeof value !== 'string') {
    return value;
  }
  return value.trim().toLowerCase();
}

/**
 * Normalizes a slug for canonical storage and uniqueness matching.
 * Non-string inputs are returned unchanged so Mongoose validation/casting handles them cleanly.
 */
export function normalizeSlug(value: string): string;
export function normalizeSlug(value: unknown): unknown;
export function normalizeSlug(value: unknown): unknown {
  if (typeof value !== 'string') {
    return value;
  }
  return value.trim().toLowerCase();
}

/**
 * Validates whether a canonical branch key is non-empty, bounded, and free of unsafe Git ref
 * characters, control characters, or embedded plaintext secrets.
 */
export function isValidBranchKey(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length >= 1 &&
    value.length <= MAX_FINDING_BRANCH_KEY_LENGTH &&
    !hasControlCharacter(value) &&
    !UNSAFE_BRANCH_KEY_REGEX.test(value) &&
    !containsPlaintextSecretPattern(value)
  );
}

/**
 * Normalizes a Git reference into its canonical branch-level finding grouping key.
 * Strips ONLY a single leading `refs/heads/` prefix (after outer whitespace trimming),
 * preserving case sensitivity, `refs/tags/*`, `refs/pull/*`, and commit SHAs.
 * Throws if the resulting branch key is empty or invalid.
 */
export function normalizeBranchKey(ref: string): string {
  if (typeof ref !== 'string') {
    throw new Error('Branch reference must be a non-empty string');
  }
  const trimmed = ref.trim();
  const normalized = trimmed.startsWith(REFS_HEADS_PREFIX)
    ? trimmed.slice(REFS_HEADS_PREFIX.length)
    : trimmed;

  if (!isValidBranchKey(normalized)) {
    throw new Error('Branch reference is empty or contains unsafe characters');
  }

  return normalized;
}

/**
 * Retrieves an existing compiled Mongoose model or registers a new one,
 * preventing OverwriteModelError during repeated imports or watch-mode reloads.
 */
export function getOrCreateModel<T>(name: string, schema: Schema<T>): Model<T> {
  const existing = mongoose.models[name] as Model<T> | undefined;
  return existing ?? mongoose.model<T>(name, schema);
}
