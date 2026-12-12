import { describe, expect, it, vi } from 'vitest';
import {
  ALL_DATABASE_MODELS,
  syncAllDatabaseIndexes,
  type IndexSyncableModel,
} from '../indexes.js';

describe('syncAllDatabaseIndexes', () => {
  it('registers all 33 database models', () => {
    expect(ALL_DATABASE_MODELS).toHaveLength(33);
    const names = new Set(ALL_DATABASE_MODELS.map((model) => model.modelName));
    expect(names.size).toBe(33);
  });

  it('synchronizes indexes for every model in order', async () => {
    const order: string[] = [];
    const models: IndexSyncableModel[] = [
      {
        modelName: 'Alpha',
        syncIndexes: vi.fn(async () => {
          order.push('Alpha');
        }),
      },
      {
        modelName: 'Beta',
        syncIndexes: vi.fn(async () => {
          order.push('Beta');
        }),
      },
    ];

    const synced = await syncAllDatabaseIndexes(models);

    expect(synced).toEqual(['Alpha', 'Beta']);
    expect(order).toEqual(['Alpha', 'Beta']);
  });

  it('fails loudly with model context when index synchronization throws', async () => {
    const models: IndexSyncableModel[] = [
      {
        modelName: 'User',
        syncIndexes: vi.fn(async () => undefined),
      },
      {
        modelName: 'Scan',
        syncIndexes: vi.fn(async () => {
          throw new Error('E11000 duplicate key error');
        }),
      },
    ];

    await expect(syncAllDatabaseIndexes(models)).rejects.toThrow(
      'Failed to synchronize MongoDB indexes for model "Scan": E11000 duplicate key error'
    );
  });
});
