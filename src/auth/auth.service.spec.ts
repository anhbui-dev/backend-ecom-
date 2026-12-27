import { ConflictException, UnauthorizedException } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { Test, TestingModule } from '@nestjs/testing';
import { getRepositoryToken, TypeOrmModule } from '@nestjs/typeorm';
import { createHash } from 'node:crypto';
import {
  DataSource,
  EntityManager,
  IsNull,
  QueryFailedError,
  Repository,
} from 'typeorm';
import { validateEnv } from '../config/env.validation';
import { buildDataSourceOptions } from '../database/data-source-options';
import type { AccessTokenPayload } from './auth.types';
import { AuthModule } from './auth.module';
import { AuthService } from './auth.service';
import { RefreshToken } from './entities/refresh-token.entity';
import { User, UserRole } from './entities/user.entity';
import * as passwordUtil from './password.util';

interface VerifiedAccessPayload extends AccessTokenPayload {
  iat: number;
  exp: number;
}

const sha256 = (raw: string): string =>
  createHash('sha256').update(raw).digest('hex');

async function captureUnauthorized(
  promise: Promise<unknown>,
): Promise<UnauthorizedException> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof UnauthorizedException) {
      return err;
    }
    throw err;
  }
  throw new Error('Expected promise to reject');
}

describe('AuthService', () => {
  let moduleRef: TestingModule;
  let service: AuthService;
  let dataSource: DataSource;
  let jwtService: JwtService;
  let users: Repository<User>;
  let refreshTokens: Repository<RefreshToken>;

  beforeAll(async () => {
    moduleRef = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          isGlobal: true,
          ignoreEnvFile: true,
          validate: validateEnv,
        }),
        TypeOrmModule.forRoot({
          ...buildDataSourceOptions({
            databasePath: ':memory:',
            migrationsRun: true,
          }),
        }),
        AuthModule,
      ],
    }).compile();
    await moduleRef.init();
    service = moduleRef.get(AuthService);
    dataSource = moduleRef.get(DataSource);
    jwtService = moduleRef.get(JwtService, { strict: false });
    users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
    refreshTokens = moduleRef.get<Repository<RefreshToken>>(
      getRepositoryToken(RefreshToken),
    );
  });

  beforeEach(async () => {
    await refreshTokens.clear();
    await users.clear();
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  afterAll(async () => {
    await moduleRef.close();
  });

  it('register creates a customer and returns a token pair', async () => {
    const res = await service.register({
      email: ' User@Example.com ',
      password: 'password123',
    });

    expect(Object.keys(res).sort()).toEqual([
      'accessToken',
      'expiresIn',
      'refreshToken',
      'tokenType',
      'user',
    ]);
    expect(res.tokenType).toBe('Bearer');
    expect(res.expiresIn).toBe(900);
    expect(res.user.email).toBe('user@example.com');
    expect(res.user.role).toBe(UserRole.CUSTOMER);
    expect(res.refreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(res.user.createdAt).toBeInstanceOf(Date);
    expect(Object.keys(res.user).sort()).toEqual([
      'createdAt',
      'email',
      'id',
      'role',
    ]);
    expect(JSON.stringify(res)).not.toContain('passwordHash');

    const dbUser = await users
      .createQueryBuilder('u')
      .addSelect('u.passwordHash')
      .where('u.id = :id', { id: res.user.id })
      .getOneOrFail();
    expect(dbUser.email).toBe('user@example.com');
    expect(dbUser.role).toBe(UserRole.CUSTOMER);
    expect(dbUser.passwordHash.startsWith('scrypt$')).toBe(true);
    expect(dbUser.passwordHash).not.toBe('password123');

    const tokenRows = await refreshTokens.find({
      where: { userId: res.user.id },
    });
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0].tokenHash).toBe(sha256(res.refreshToken));
    expect(tokenRows[0].tokenHash).not.toBe(res.refreshToken);
    expect(tokenRows[0].revokedAt).toBeNull();
  });

  it('register stores the access token with sub/email/role/type access claims', async () => {
    const res = await service.register({
      email: 'claims@example.com',
      password: 'password123',
    });
    const payload = await jwtService.verifyAsync<VerifiedAccessPayload>(
      res.accessToken,
    );
    expect(payload.sub).toBe(res.user.id);
    expect(payload.email).toBe('claims@example.com');
    expect(payload.role).toBe(UserRole.CUSTOMER);
    expect(payload.type).toBe('access');
    expect(payload.exp - payload.iat).toBe(900);

    const header = JSON.parse(
      Buffer.from(res.accessToken.split('.')[0], 'base64url').toString('utf8'),
    ) as { alg?: string };
    expect(header.alg).toBe('HS256');
  });

  it('register rejects duplicate emails case-insensitively', async () => {
    await service.register({
      email: 'user@example.com',
      password: 'password123',
    });
    const saveSpy = jest.spyOn(users, 'save');
    await expect(
      service.register({ email: 'USER@Example.com', password: 'password123' }),
    ).rejects.toThrow(new ConflictException('Email already registered'));
    expect(saveSpy).not.toHaveBeenCalled();
    expect(await users.count()).toBe(1);
  });

  it('register maps a unique-constraint race to 409', async () => {
    const saveSpy = jest
      .spyOn(users, 'save')
      .mockRejectedValueOnce(
        new QueryFailedError(
          'INSERT',
          [],
          new Error('UNIQUE constraint failed: users.email'),
        ),
      );
    await expect(
      service.register({ email: 'race@example.com', password: 'password123' }),
    ).rejects.toThrow(new ConflictException('Email already registered'));
    expect(saveSpy).toHaveBeenCalledTimes(1);

    saveSpy.mockRejectedValueOnce(
      new QueryFailedError('INSERT', [], new Error('database is locked')),
    );
    await expect(
      service.register({ email: 'race2@example.com', password: 'password123' }),
    ).rejects.toThrow(QueryFailedError);

    const plainUniqueError = new Error('UNIQUE constraint failed: users.email');
    saveSpy.mockRejectedValueOnce(plainUniqueError);
    await expect(
      service.register({ email: 'race3@example.com', password: 'password123' }),
    ).rejects.toBe(plainUniqueError);
  });

  it('login returns a token pair for valid credentials', async () => {
    const reg = await service.register({
      email: 'login@example.com',
      password: 'password123',
    });
    const login = await service.login({
      email: 'LOGIN@Example.com',
      password: 'password123',
    });
    expect(login.refreshToken).not.toBe(reg.refreshToken);
    expect(login.user).toEqual(reg.user);
    expect(login.tokenType).toBe('Bearer');
    expect(login.expiresIn).toBe(900);

    const rows = await refreshTokens.find({
      where: { userId: reg.user.id },
    });
    expect(rows).toHaveLength(2);
    expect(rows.every((row) => row.revokedAt === null)).toBe(true);
  });

  it('login rejects a wrong password with Invalid credentials', async () => {
    await service.register({
      email: 'wrong@example.com',
      password: 'password123',
    });
    const err = await captureUnauthorized(
      service.login({ email: 'wrong@example.com', password: 'wrongpass' }),
    );
    expect(err.message).toBe('Invalid credentials');
    expect(err.getStatus()).toBe(401);
  });

  it('login rejects an unknown email with the same error and equalised hashing', async () => {
    await service.register({
      email: 'known@example.com',
      password: 'password123',
    });
    const wrong = await captureUnauthorized(
      service.login({ email: 'known@example.com', password: 'wrongpass' }),
    );
    const hashSpy = jest.spyOn(passwordUtil, 'hashPassword');
    const unknown = await captureUnauthorized(
      service.login({ email: 'nobody@example.com', password: 'password123' }),
    );
    expect(unknown.message).toBe(wrong.message);
    expect(unknown.getStatus()).toBe(wrong.getStatus());
    expect(unknown.message).toBe('Invalid credentials');
    expect(hashSpy).toHaveBeenCalledWith('password123');
  });

  it('login normalises the email', async () => {
    await service.register({
      email: 'user@example.com',
      password: 'password123',
    });
    const login = await service.login({
      email: ' USER@example.com ',
      password: 'password123',
    });
    expect(login.user.email).toBe('user@example.com');
  });

  it('refresh rotates the token', async () => {
    const reg = await service.register({
      email: 'rotate@example.com',
      password: 'password123',
    });
    const before = Date.now();
    const rotated = await service.refresh(reg.refreshToken);
    const after = Date.now();
    expect(rotated.refreshToken).not.toBe(reg.refreshToken);
    expect(rotated.user).toEqual(reg.user);

    const oldRow = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(reg.refreshToken) },
    });
    expect(oldRow.revokedAt).not.toBeNull();
    const newRow = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(rotated.refreshToken) },
    });
    expect(newRow.revokedAt).toBeNull();
    expect(newRow.tokenHash).not.toBe(rotated.refreshToken);
    const weekMs = 7 * 86_400_000;
    expect(newRow.expiresAt.getTime()).toBeGreaterThanOrEqual(
      before + weekMs - 1000,
    );
    expect(newRow.expiresAt.getTime()).toBeLessThanOrEqual(
      after + weekMs + 1000,
    );
    expect(await refreshTokens.count()).toBe(2);

    const payload = await jwtService.verifyAsync<VerifiedAccessPayload>(
      rotated.accessToken,
    );
    expect(payload.sub).toBe(reg.user.id);
    expect(payload.type).toBe('access');
  });

  it('refresh rejects an unknown token and a malformed token', async () => {
    await expect(service.refresh('unknown-token')).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
    await expect(service.refresh('')).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
  });

  it('refresh rejects an expired token', async () => {
    const user = await users.save(
      users.create({
        email: 'expired@example.com',
        passwordHash: 'unused-hash',
        role: UserRole.CUSTOMER,
      }),
    );
    const raw = 'expired-refresh-token';
    const tokenHash = sha256(raw);
    await refreshTokens.save(
      refreshTokens.create({
        userId: user.id,
        tokenHash,
        expiresAt: new Date(Date.now() - 1000),
        revokedAt: null,
      }),
    );
    await expect(service.refresh(raw)).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
    const row = await refreshTokens.findOneOrFail({ where: { tokenHash } });
    expect(row.revokedAt).toBeNull();
    expect(await refreshTokens.count()).toBe(1);
  });

  it('refresh rejects a token expiring exactly now', async () => {
    const fixedNow = new Date('2026-06-01T00:00:00.000Z');
    const raw = 'boundary-refresh-token';
    const row = {
      id: 'token-id',
      userId: 'user-id',
      tokenHash: sha256(raw),
      expiresAt: fixedNow,
      revokedAt: null,
      createdAt: fixedNow,
    } as unknown as RefreshToken;
    const tokenRepo = {
      findOne: jest.fn().mockResolvedValue(row),
      update: jest.fn().mockResolvedValue({ affected: 1 }),
      create: jest.fn((value: unknown) => value),
      save: jest.fn().mockResolvedValue({}),
    };
    const userRepo = {
      findOne: jest.fn().mockResolvedValue({
        id: 'user-id',
        email: 'boundary@example.com',
        role: UserRole.CUSTOMER,
        createdAt: fixedNow,
      }),
    };
    const fakeManager = {
      getRepository: jest.fn((entity: unknown) =>
        entity === RefreshToken ? tokenRepo : userRepo,
      ),
    } as unknown as EntityManager;
    const transactionSpy = jest.spyOn(dataSource, 'transaction');
    (transactionSpy as unknown as jest.Mock).mockImplementation(
      (runInTransaction: (manager: EntityManager) => Promise<unknown>) =>
        runInTransaction(fakeManager),
    );

    jest.useFakeTimers();
    try {
      jest.setSystemTime(fixedNow);
      await expect(service.refresh(raw)).rejects.toThrow(
        new UnauthorizedException('Invalid or expired refresh token'),
      );
    } finally {
      jest.useRealTimers();
    }
    expect(tokenRepo.update).not.toHaveBeenCalled();
  });

  it('refresh rejects when the user no longer exists', async () => {
    const raw = 'orphan-token';
    const row = {
      id: 'token-id',
      userId: 'missing-user',
      tokenHash: sha256(raw),
      expiresAt: new Date(Date.now() + 60_000),
      revokedAt: null,
      createdAt: new Date(),
    } as unknown as RefreshToken;
    const tokenRepo = {
      findOne: jest.fn().mockResolvedValue(row),
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const userRepo = { findOne: jest.fn().mockResolvedValue(null) };
    const fakeManager = {
      getRepository: jest.fn((entity: unknown) =>
        entity === RefreshToken ? tokenRepo : userRepo,
      ),
    } as unknown as EntityManager;
    const transactionSpy = jest.spyOn(dataSource, 'transaction');
    (transactionSpy as unknown as jest.Mock).mockImplementation(
      (runInTransaction: (manager: EntityManager) => Promise<unknown>) =>
        runInTransaction(fakeManager),
    );

    await expect(service.refresh(raw)).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
    expect(tokenRepo.update).toHaveBeenCalledWith(
      { id: 'token-id', revokedAt: IsNull() },
      { revokedAt: expect.any(Date) as Date },
    );
    expect(userRepo.findOne).toHaveBeenCalledWith({
      where: { id: 'missing-user' },
    });
  });

  it('rejects access tokens signed with a different algorithm', async () => {
    const secret =
      process.env.JWT_ACCESS_SECRET ??
      'test-secret-test-secret-test-secret-1234';
    const hs512 = new JwtService({
      secret,
      signOptions: { expiresIn: 900, algorithm: 'HS512' },
    });
    const token = await hs512.signAsync({
      sub: 'user-1',
      email: 'user@example.com',
      role: UserRole.CUSTOMER,
      type: 'access',
    });
    await expect(jwtService.verifyAsync(token)).rejects.toThrow();
  });

  it('refresh revokes all active tokens when the conditional revoke loses a race', async () => {
    const raw = 'race-token';
    const row = {
      id: 'token-id',
      userId: 'user-id',
      tokenHash: sha256(raw),
      expiresAt: new Date(Date.now() + 60_000),
      revokedAt: null,
      createdAt: new Date(),
    } as unknown as RefreshToken;
    const tokenRepo = {
      findOne: jest.fn().mockResolvedValue(row),
      update: jest
        .fn()
        .mockResolvedValueOnce({ affected: 0 })
        .mockResolvedValueOnce({ affected: 1 }),
    };
    const userRepo = { findOne: jest.fn() };
    const fakeManager = {
      getRepository: jest.fn((entity: unknown) =>
        entity === RefreshToken ? tokenRepo : userRepo,
      ),
    } as unknown as EntityManager;

    const transactionSpy = jest.spyOn(dataSource, 'transaction');
    (transactionSpy as unknown as jest.Mock).mockImplementation(
      (runInTransaction: (manager: EntityManager) => Promise<unknown>) =>
        runInTransaction(fakeManager),
    );

    await expect(service.refresh(raw)).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
    expect(tokenRepo.update).toHaveBeenNthCalledWith(
      1,
      { id: 'token-id', revokedAt: IsNull() },
      { revokedAt: expect.any(Date) as Date },
    );
    expect(tokenRepo.update).toHaveBeenNthCalledWith(
      2,
      { userId: 'user-id', revokedAt: IsNull() },
      { revokedAt: expect.any(Date) as Date },
    );
    expect(userRepo.findOne).not.toHaveBeenCalled();
  });

  it('replaying a rotated refresh token revokes all active tokens of that user', async () => {
    const reg = await service.register({
      email: 'replay@example.com',
      password: 'password123',
    });
    const sessionB = await service.login({
      email: 'replay@example.com',
      password: 'password123',
    });
    const rotatedA = await service.refresh(reg.refreshToken);

    await expect(service.refresh(reg.refreshToken)).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
    const activeCount = await refreshTokens.count({
      where: { userId: reg.user.id, revokedAt: IsNull() },
    });
    expect(activeCount).toBe(0);
    const rowNewA = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(rotatedA.refreshToken) },
    });
    const rowB = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(sessionB.refreshToken) },
    });
    expect(rowNewA.revokedAt).not.toBeNull();
    expect(rowB.revokedAt).not.toBeNull();

    await expect(service.refresh(rotatedA.refreshToken)).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
    await expect(service.refresh(sessionB.refreshToken)).rejects.toThrow(
      new UnauthorizedException('Invalid or expired refresh token'),
    );
  });

  it('logout revokes only the presented refresh token', async () => {
    const reg = await service.register({
      email: 'logout@example.com',
      password: 'password123',
    });
    const sessionB = await service.login({
      email: 'logout@example.com',
      password: 'password123',
    });

    await expect(service.logout(reg.refreshToken)).resolves.toBeUndefined();
    const rowA = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(reg.refreshToken) },
    });
    const rowB = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(sessionB.refreshToken) },
    });
    expect(rowA.revokedAt).not.toBeNull();
    expect(rowB.revokedAt).toBeNull();

    const rotatedB = await service.refresh(sessionB.refreshToken);
    expect(rotatedB.refreshToken).not.toBe(sessionB.refreshToken);

    await expect(service.logout(reg.refreshToken)).resolves.toBeUndefined();
    await expect(service.logout('unknown-token')).resolves.toBeUndefined();

    const rowRotatedB = await refreshTokens.findOneOrFail({
      where: { tokenHash: sha256(rotatedB.refreshToken) },
    });
    expect(rowRotatedB.revokedAt).toBeNull();
  });

  it('logout only matches active rows for the presented token', async () => {
    const reg = await service.register({
      email: 'logout-idem@example.com',
      password: 'password123',
    });
    const updateSpy = jest.spyOn(refreshTokens, 'update');
    await service.logout(reg.refreshToken);
    expect(updateSpy).toHaveBeenCalledWith(
      { tokenHash: sha256(reg.refreshToken), revokedAt: IsNull() },
      { revokedAt: expect.any(Date) as Date },
    );
  });

  it('wires non-default access and refresh TTL settings into tokens and refresh rows', async () => {
    const originalAccessTtl = process.env.JWT_ACCESS_TTL_SECONDS;
    const originalRefreshDays = process.env.REFRESH_TOKEN_TTL_DAYS;
    process.env.JWT_ACCESS_TTL_SECONDS = '120';
    process.env.REFRESH_TOKEN_TTL_DAYS = '3';
    let customModule: TestingModule | undefined;
    try {
      customModule = await Test.createTestingModule({
        imports: [
          ConfigModule.forRoot({
            isGlobal: true,
            ignoreEnvFile: true,
            validate: validateEnv,
          }),
          TypeOrmModule.forRoot({
            ...buildDataSourceOptions({
              databasePath: ':memory:',
              migrationsRun: true,
            }),
          }),
          AuthModule,
        ],
      }).compile();
      await customModule.init();

      const customService = customModule.get(AuthService);
      const customJwt = customModule.get(JwtService, { strict: false });
      const customTokens = customModule.get<Repository<RefreshToken>>(
        getRepositoryToken(RefreshToken),
      );
      const before = Date.now();
      const res = await customService.register({
        email: 'custom-ttl@example.com',
        password: 'password123',
      });
      const after = Date.now();

      expect(res.expiresIn).toBe(120);
      const payload = await customJwt.verifyAsync<VerifiedAccessPayload>(
        res.accessToken,
      );
      expect(payload.exp - payload.iat).toBe(120);
      const row = await customTokens.findOneOrFail({
        where: { tokenHash: sha256(res.refreshToken) },
      });
      const threeDaysMs = 3 * 86_400_000;
      expect(row.expiresAt.getTime()).toBeGreaterThanOrEqual(
        before + threeDaysMs - 1000,
      );
      expect(row.expiresAt.getTime()).toBeLessThanOrEqual(
        after + threeDaysMs + 1000,
      );
    } finally {
      if (customModule) {
        await customModule.close();
      }
      process.env.JWT_ACCESS_TTL_SECONDS = originalAccessTtl;
      process.env.REFRESH_TOKEN_TTL_DAYS = originalRefreshDays;
    }
  });

  it('getProfile returns the public user without passwordHash', async () => {
    const reg = await service.register({
      email: 'profile@example.com',
      password: 'password123',
    });
    const profile = await service.getProfile(reg.user.id);
    expect(profile).toEqual(reg.user);
    expect(Object.keys(profile).sort()).toEqual([
      'createdAt',
      'email',
      'id',
      'role',
    ]);
    expect(profile).not.toHaveProperty('passwordHash');
  });

  it('getProfile throws UnauthorizedException for an unknown user id', async () => {
    await expect(
      service.getProfile('00000000-0000-0000-0000-000000000000'),
    ).rejects.toThrow(
      new UnauthorizedException('Invalid or expired access token'),
    );
  });
});
