import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDataSourceOptions } from './data-source-options';

describe('buildDataSourceOptions', () => {
  it('creates missing parent directories for a nested file database path', () => {
    const root = mkdtempSync(join(tmpdir(), 'af-local1-ds-'));
    const databasePath = join(root, 'nested', 'deeper', 'test.sqlite');
    try {
      const options = buildDataSourceOptions({ databasePath });
      expect(options.database).toBe(databasePath);
      expect(existsSync(join(root, 'nested', 'deeper'))).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
