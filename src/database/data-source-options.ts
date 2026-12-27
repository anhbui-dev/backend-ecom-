import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import type { BetterSqlite3ConnectionOptions } from 'typeorm/driver/better-sqlite3/BetterSqlite3ConnectionOptions';
import { User } from '../auth/entities/user.entity';
import { RefreshToken } from '../auth/entities/refresh-token.entity';
import { CreateAuthTables1798383000000 } from './migrations/1798383000000-CreateAuthTables';

export function buildDataSourceOptions(opts: {
  databasePath: string;
  migrationsRun?: boolean;
}): BetterSqlite3ConnectionOptions {
  if (opts.databasePath !== ':memory:') {
    mkdirSync(dirname(opts.databasePath), { recursive: true });
  }
  return {
    type: 'better-sqlite3',
    database: opts.databasePath,
    entities: [User, RefreshToken],
    migrations: [CreateAuthTables1798383000000],
    synchronize: false,
    migrationsRun: opts.migrationsRun ?? false,
  };
}
