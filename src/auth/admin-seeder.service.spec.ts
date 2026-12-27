import { Logger } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import type { ConfigService } from '@nestjs/config';
import { Test, TestingModule } from '@nestjs/testing';
import { getRepositoryToken, TypeOrmModule } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DataSource, QueryFailedError, Repository } from 'typeorm';
import { validateEnv } from '../config/env.validation';
import { buildDataSourceOptions } from '../database/data-source-options';
import { AdminSeederService } from './admin-seeder.service';
import { AuthModule } from './auth.module';
import { User, UserRole } from './entities/user.entity';
import { hashPassword, verifyPassword } from './password.util';

const dbPath = join(tmpdir(), `af-local1-seeder-${randomUUID()}.sqlite`);

async function startModule(
  adminEmail: string,
  adminPassword: string,
): Promise<TestingModule> {
  const originalEmail = process.env.ADMIN_EMAIL;
  const originalPassword = process.env.ADMIN_PASSWORD;
  process.env.ADMIN_EMAIL = adminEmail;
  process.env.ADMIN_PASSWORD = adminPassword;
  try {
    const moduleRef = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          ignoreEnvFile: true,
          validate: validateEnv,
        }),
        TypeOrmModule.forRoot({
          ...buildDataSourceOptions({
            databasePath: dbPath,
            migrationsRun: true,
          }),
        }),
        AuthModule,
      ],
    }).compile();
    await moduleRef.init();
    return moduleRef;
  } finally {
    process.env.ADMIN_EMAIL = originalEmail;
    process.env.ADMIN_PASSWORD = originalPassword;
  }
}

async function withUserRepo<T>(
  fn: (repo: Repository<User>) => Promise<T>,
): Promise<T> {
  const dataSource = new DataSource(
    buildDataSourceOptions({ databasePath: dbPath, migrationsRun: true }),
  );
  await dataSource.initialize();
  try {
    return await fn(dataSource.getRepository(User));
  } finally {
    await dataSource.destroy();
  }
}

async function loadUserWithHash(
  repo: Repository<User>,
  email: string,
): Promise<User> {
  return repo
    .createQueryBuilder('u')
    .addSelect('u.passwordHash')
    .where('u.email = :email', { email })
    .getOneOrFail();
}

async function closeModule(
  moduleRef: TestingModule | undefined,
): Promise<void> {
  if (!moduleRef) {
    return;
  }
  try {
    const dataSource = moduleRef.get(DataSource, { strict: false });
    if (dataSource?.isInitialized) {
      await dataSource.destroy();
    }
  } catch {
    // module failed before DataSource was resolvable
  }
  try {
    await moduleRef.close();
  } catch {
    // init already failed
  }
}

describe('AdminSeederService', () => {
  beforeEach(async () => {
    await withUserRepo((repo) => repo.clear());
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  afterAll(() => {
    for (const suffix of ['', '-journal', '-wal', '-shm']) {
      rmSync(`${dbPath}${suffix}`, { force: true });
    }
  });

  it('does nothing when ADMIN_EMAIL and ADMIN_PASSWORD are empty', async () => {
    const moduleRef = await startModule('', '');
    try {
      const users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
      expect(await users.count()).toBe(0);
    } finally {
      await moduleRef.close();
    }
  });

  it('is a no-op when one env value is missing even if validation was bypassed', async () => {
    const findOne = jest.fn();
    const usersRepo = {
      findOne,
      create: jest.fn(),
      save: jest.fn(),
      update: jest.fn(),
    } as unknown as Repository<User>;
    const emailOnlyConfig = {
      get: (key: string) => (key === 'ADMIN_EMAIL' ? 'admin@example.com' : ''),
    } as unknown as ConfigService;
    const passwordOnlyConfig = {
      get: (key: string) => (key === 'ADMIN_PASSWORD' ? 'AdminPass123' : ''),
    } as unknown as ConfigService;

    await new AdminSeederService(
      usersRepo,
      emailOnlyConfig,
    ).onApplicationBootstrap();
    await new AdminSeederService(
      usersRepo,
      passwordOnlyConfig,
    ).onApplicationBootstrap();

    expect(findOne).not.toHaveBeenCalled();
  });

  it('normalises the email when config validation was bypassed', async () => {
    const findOne = jest.fn().mockResolvedValue({
      id: 'u1',
      email: 'admin@example.com',
      role: UserRole.ADMIN,
    });
    const update = jest.fn();
    const usersRepo = {
      findOne,
      create: jest.fn(),
      save: jest.fn(),
      update,
    } as unknown as Repository<User>;
    const config = {
      get: (key: string) =>
        key === 'ADMIN_EMAIL' ? ' Admin@Example.com ' : 'AdminPass123',
    } as unknown as ConfigService;

    await new AdminSeederService(usersRepo, config).onApplicationBootstrap();

    expect(findOne).toHaveBeenCalledWith({
      where: { email: 'admin@example.com' },
    });
    expect(update).not.toHaveBeenCalled();
  });

  it('creates an admin user at bootstrap when both are set', async () => {
    const moduleRef = await startModule(' Admin@Example.com ', 'AdminPass123');
    try {
      const users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
      expect(await users.count()).toBe(1);
      const user = await loadUserWithHash(users, 'admin@example.com');
      expect(user.role).toBe(UserRole.ADMIN);
      expect(user.passwordHash.startsWith('scrypt$')).toBe(true);
      expect(user.passwordHash).not.toBe('AdminPass123');
      expect(await verifyPassword('AdminPass123', user.passwordHash)).toBe(
        true,
      );
    } finally {
      await moduleRef.close();
    }
  });

  it('promotes an existing customer and keeps the existing password hash', async () => {
    const first = await startModule('', '');
    try {
      const users = first.get<Repository<User>>(getRepositoryToken(User));
      await users.save(
        users.create({
          email: 'admin@example.com',
          passwordHash: await hashPassword('CustomerPass1'),
          role: UserRole.CUSTOMER,
        }),
      );
    } finally {
      await first.close();
    }

    const second = await startModule('Admin@Example.com', 'EnvPass12345');
    try {
      const users = second.get<Repository<User>>(getRepositoryToken(User));
      expect(await users.count()).toBe(1);
      const user = await loadUserWithHash(users, 'admin@example.com');
      expect(user.role).toBe(UserRole.ADMIN);
      expect(await verifyPassword('CustomerPass1', user.passwordHash)).toBe(
        true,
      );
      expect(await verifyPassword('EnvPass12345', user.passwordHash)).toBe(
        false,
      );
    } finally {
      await second.close();
    }
  });

  it('is idempotent across a second boot', async () => {
    const first = await startModule('admin@example.com', 'AdminPass123');
    let firstHash = '';
    try {
      const users = first.get<Repository<User>>(getRepositoryToken(User));
      firstHash = (await loadUserWithHash(users, 'admin@example.com'))
        .passwordHash;
    } finally {
      await first.close();
    }

    const logSpy = jest.spyOn(Logger.prototype, 'log');
    const second = await startModule('admin@example.com', 'AdminPass123');
    try {
      const users = second.get<Repository<User>>(getRepositoryToken(User));
      expect(await users.count()).toBe(1);
      const user = await loadUserWithHash(users, 'admin@example.com');
      expect(user.passwordHash).toBe(firstHash);
      expect(user.role).toBe(UserRole.ADMIN);
    } finally {
      await second.close();
    }
    expect(logSpy).not.toHaveBeenCalledWith(
      'Admin user created from env: admin@example.com',
    );
    expect(logSpy).not.toHaveBeenCalledWith(
      'Existing user promoted to admin from env: admin@example.com',
    );
  });

  it('never logs the password', async () => {
    const logSpy = jest.spyOn(Logger.prototype, 'log');

    const createModule = await startModule(
      'create@example.com',
      'AdminPass123',
    );
    try {
      const users = createModule.get<Repository<User>>(
        getRepositoryToken(User),
      );
      expect(await users.count()).toBe(1);
    } finally {
      await createModule.close();
    }

    await withUserRepo(async (repo) => {
      await repo.save(
        repo.create({
          email: 'promote@example.com',
          passwordHash: await hashPassword('CustomerPass1'),
          role: UserRole.CUSTOMER,
        }),
      );
    });

    const promoteModule = await startModule(
      'promote@example.com',
      'EnvPass12345',
    );
    try {
      const users = promoteModule.get<Repository<User>>(
        getRepositoryToken(User),
      );
      const user = await loadUserWithHash(users, 'promote@example.com');
      expect(user.role).toBe(UserRole.ADMIN);
    } finally {
      await promoteModule.close();
    }

    const messages = logSpy.mock.calls
      .map((args) => (args as unknown[]).map((part) => String(part)).join(' '))
      .join('\n');
    expect(messages).toContain(
      'Admin user created from env: create@example.com',
    );
    expect(messages).toContain(
      'Existing user promoted to admin from env: promote@example.com',
    );
    expect(messages).not.toContain('AdminPass123');
    expect(messages).not.toContain('EnvPass12345');
    expect(messages).not.toContain('scrypt$');
  });

  it('promotes when the insert loses a unique-constraint race', async () => {
    const originalEmail = process.env.ADMIN_EMAIL;
    const originalPassword = process.env.ADMIN_PASSWORD;
    process.env.ADMIN_EMAIL = 'admin@example.com';
    process.env.ADMIN_PASSWORD = 'AdminPass123';
    let moduleRef: TestingModule | undefined;
    try {
      moduleRef = await Test.createTestingModule({
        imports: [
          ConfigModule.forRoot({
            isGlobal: true,
            ignoreEnvFile: true,
            validate: validateEnv,
          }),
          TypeOrmModule.forRoot({
            ...buildDataSourceOptions({
              databasePath: dbPath,
              migrationsRun: true,
            }),
          }),
          AuthModule,
        ],
      }).compile();

      const users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
      const existing = {
        id: '11111111-1111-4111-8111-111111111111',
        email: 'admin@example.com',
        role: UserRole.CUSTOMER,
      } as unknown as User;
      const findOneSpy = jest.spyOn(users, 'findOne');
      (findOneSpy as unknown as jest.Mock)
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(existing);
      const saveSpy = jest.spyOn(users, 'save');
      (saveSpy as unknown as jest.Mock).mockRejectedValueOnce(
        new QueryFailedError(
          'INSERT',
          [],
          new Error('UNIQUE constraint failed: users.email'),
        ),
      );
      const updateSpy = jest.spyOn(users, 'update');
      (updateSpy as unknown as jest.Mock).mockResolvedValue({
        affected: 1,
        raw: [],
        generatedMaps: [],
      });

      await moduleRef.init();

      expect(saveSpy).toHaveBeenCalled();
      expect(updateSpy).toHaveBeenCalledWith(
        { id: existing.id },
        { role: UserRole.ADMIN },
      );
    } finally {
      if (moduleRef) {
        await moduleRef.close();
      }
      process.env.ADMIN_EMAIL = originalEmail;
      process.env.ADMIN_PASSWORD = originalPassword;
    }
  });

  it('rethrows a non-unique save error and does not promote an existing user', async () => {
    const originalEmail = process.env.ADMIN_EMAIL;
    const originalPassword = process.env.ADMIN_PASSWORD;
    process.env.ADMIN_EMAIL = 'admin@example.com';
    process.env.ADMIN_PASSWORD = 'AdminPass123';
    let moduleRef: TestingModule | undefined;
    try {
      moduleRef = await Test.createTestingModule({
        imports: [
          ConfigModule.forRoot({
            isGlobal: true,
            ignoreEnvFile: true,
            validate: validateEnv,
          }),
          TypeOrmModule.forRoot({
            ...buildDataSourceOptions({
              databasePath: dbPath,
              migrationsRun: true,
            }),
          }),
          AuthModule,
        ],
      }).compile();

      const users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
      const existing = {
        id: '22222222-2222-4222-8222-222222222222',
        email: 'admin@example.com',
        role: UserRole.CUSTOMER,
      } as unknown as User;
      const findOneSpy = jest.spyOn(users, 'findOne');
      (findOneSpy as unknown as jest.Mock)
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(existing);
      const saveError = new QueryFailedError(
        'INSERT',
        [],
        new Error('database is locked'),
      );
      const saveSpy = jest.spyOn(users, 'save');
      (saveSpy as unknown as jest.Mock).mockRejectedValueOnce(saveError);
      const updateSpy = jest.spyOn(users, 'update');
      (updateSpy as unknown as jest.Mock).mockResolvedValue({
        affected: 1,
        raw: [],
        generatedMaps: [],
      });
      const logSpy = jest.spyOn(Logger.prototype, 'log');

      await expect(moduleRef.init()).rejects.toBe(saveError);

      expect(saveSpy).toHaveBeenCalledTimes(1);
      expect(updateSpy).not.toHaveBeenCalled();
      expect(logSpy).not.toHaveBeenCalledWith(
        'Existing user promoted to admin from env: admin@example.com',
      );
    } finally {
      await closeModule(moduleRef);
      process.env.ADMIN_EMAIL = originalEmail;
      process.env.ADMIN_PASSWORD = originalPassword;
    }
  });

  it('rethrows the unique-constraint error when the reloaded user is still missing', async () => {
    const originalEmail = process.env.ADMIN_EMAIL;
    const originalPassword = process.env.ADMIN_PASSWORD;
    process.env.ADMIN_EMAIL = 'admin@example.com';
    process.env.ADMIN_PASSWORD = 'AdminPass123';
    let moduleRef: TestingModule | undefined;
    try {
      moduleRef = await Test.createTestingModule({
        imports: [
          ConfigModule.forRoot({
            isGlobal: true,
            ignoreEnvFile: true,
            validate: validateEnv,
          }),
          TypeOrmModule.forRoot({
            ...buildDataSourceOptions({
              databasePath: dbPath,
              migrationsRun: true,
            }),
          }),
          AuthModule,
        ],
      }).compile();

      const users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
      const findOneSpy = jest.spyOn(users, 'findOne');
      (findOneSpy as unknown as jest.Mock).mockResolvedValue(null);
      const saveSpy = jest.spyOn(users, 'save');
      (saveSpy as unknown as jest.Mock).mockRejectedValue(
        new QueryFailedError(
          'INSERT',
          [],
          new Error('UNIQUE constraint failed: users.email'),
        ),
      );

      await expect(moduleRef.init()).rejects.toThrow(QueryFailedError);
    } finally {
      await closeModule(moduleRef);
      process.env.ADMIN_EMAIL = originalEmail;
      process.env.ADMIN_PASSWORD = originalPassword;
    }
  });

  it('aborts startup when the database is not migrated', async () => {
    const originalEmail = process.env.ADMIN_EMAIL;
    const originalPassword = process.env.ADMIN_PASSWORD;
    const unmigratedDbPath = join(
      tmpdir(),
      `af-local1-seeder-unmigrated-${randomUUID()}.sqlite`,
    );
    process.env.ADMIN_EMAIL = 'admin@example.com';
    process.env.ADMIN_PASSWORD = 'AdminPass123';
    let moduleRef: TestingModule | undefined;
    try {
      moduleRef = await Test.createTestingModule({
        imports: [
          ConfigModule.forRoot({
            isGlobal: true,
            ignoreEnvFile: true,
            validate: validateEnv,
          }),
          TypeOrmModule.forRoot({
            ...buildDataSourceOptions({ databasePath: unmigratedDbPath }),
          }),
          AuthModule,
        ],
      }).compile();

      // shortcut: better-sqlite3's shared native addon emits the SqliteError class from whichever Jest realm loaded it first, so rejects.toThrow's realm instanceof check flickers; assert the message directly.
      let initError: unknown;
      try {
        await moduleRef.init();
      } catch (err) {
        initError = err;
      }
      expect(initError).toBeDefined();
      expect((initError as { message?: string }).message).toMatch(
        /no such table: users/,
      );
    } finally {
      await closeModule(moduleRef);
      for (const suffix of ['', '-journal', '-wal', '-shm']) {
        rmSync(`${unmigratedDbPath}${suffix}`, { force: true });
      }
      process.env.ADMIN_EMAIL = originalEmail;
      process.env.ADMIN_PASSWORD = originalPassword;
    }
  });
});
