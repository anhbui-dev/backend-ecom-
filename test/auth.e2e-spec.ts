import { INestApplication } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import { createHash, randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { App } from 'supertest/types';
import { DataSource, IsNull } from 'typeorm';
import { AppModule } from './../src/app.module';
import type {
  AccessTokenPayload,
  AuthTokensResponse,
  PublicUser,
} from './../src/auth/auth.types';
import { RefreshToken } from './../src/auth/entities/refresh-token.entity';
import { User, UserRole } from './../src/auth/entities/user.entity';
import { buildDataSourceOptions } from './../src/database/data-source-options';

interface ErrorBody {
  statusCode: number;
  message: string | string[];
  error: string;
}

const INVALID_REFRESH_BODY: ErrorBody = {
  statusCode: 401,
  message: 'Invalid or expired refresh token',
  error: 'Unauthorized',
};

const INVALID_ACCESS_BODY: ErrorBody = {
  statusCode: 401,
  message: 'Invalid or expired access token',
  error: 'Unauthorized',
};

const sha256 = (raw: string): string =>
  createHash('sha256').update(raw).digest('hex');

function restoreEnv(key: string, value: string | undefined): void {
  if (value === undefined) {
    delete process.env[key];
  } else {
    process.env[key] = value;
  }
}

describe('Auth (e2e)', () => {
  let app: INestApplication<App>;
  let dataSource: DataSource;

  beforeAll(async () => {
    const moduleFixture = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();
    app = moduleFixture.createNestApplication();
    await app.init();
    dataSource = app.get(DataSource);
    await dataSource.runMigrations();
  });

  beforeEach(async () => {
    await dataSource.getRepository(RefreshToken).clear();
    await dataSource.getRepository(User).clear();
  });

  afterAll(async () => {
    await app.close();
  });

  function authHeader(token: string): string {
    return `Bearer ${token}`;
  }

  async function registerUser(
    email: string,
    password: string,
  ): Promise<AuthTokensResponse> {
    const res = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email, password });
    expect(res.status).toBe(201);
    return res.body as AuthTokensResponse;
  }

  async function jwt(): Promise<JwtService> {
    return app.get(JwtService, { strict: false });
  }

  it('POST /auth/register returns 201 with a token pair and a public user', async () => {
    const res = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'User@Example.com', password: 'password123' });
    expect(res.status).toBe(201);
    const body = res.body as AuthTokensResponse;
    expect(Object.keys(body).sort()).toEqual([
      'accessToken',
      'expiresIn',
      'refreshToken',
      'tokenType',
      'user',
    ]);
    expect(body.tokenType).toBe('Bearer');
    expect(body.expiresIn).toBe(900);
    expect(body.user.role).toBe(UserRole.CUSTOMER);
    expect(body.user.email).toBe('user@example.com');
    expect(Object.keys(body.user).sort()).toEqual([
      'createdAt',
      'email',
      'id',
      'role',
    ]);
    expect(JSON.stringify(body)).not.toContain('passwordHash');

    const users = dataSource.getRepository(User);
    expect(await users.count()).toBe(1);
    const dbUser = await users
      .createQueryBuilder('u')
      .addSelect('u.passwordHash')
      .where('u.id = :id', { id: body.user.id })
      .getOneOrFail();
    expect(dbUser.passwordHash.startsWith('scrypt$')).toBe(true);
    expect(dbUser.passwordHash).not.toBe('password123');
    expect(dbUser.role).toBe(UserRole.CUSTOMER);

    const tokens = dataSource.getRepository(RefreshToken);
    const tokenRow = await tokens.findOneOrFail({
      where: { userId: body.user.id },
    });
    expect(tokenRow.tokenHash).toBe(sha256(body.refreshToken));
    await expect(
      tokens.save(
        tokens.create({
          userId: body.user.id,
          tokenHash: tokenRow.tokenHash,
          expiresAt: new Date(),
          revokedAt: null,
        }),
      ),
    ).rejects.toThrow(/UNIQUE constraint failed: refresh_tokens\.tokenHash/);
    expect(await tokens.count()).toBe(1);
  });

  it('POST /auth/register rejects a duplicate email with 409', async () => {
    await registerUser('user@example.com', 'password123');
    const res = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'USER@Example.com', password: 'password123' });
    expect(res.status).toBe(409);
    expect(res.body as ErrorBody).toEqual({
      statusCode: 409,
      message: 'Email already registered',
      error: 'Conflict',
    });
    const users = dataSource.getRepository(User);
    expect(await users.count()).toBe(1);
    await expect(
      users.save(
        users.create({
          email: 'user@example.com',
          passwordHash: 'x',
          role: UserRole.CUSTOMER,
        }),
      ),
    ).rejects.toThrow(/UNIQUE constraint failed: users\.email/);
  });

  it('POST /auth/register validates the body', async () => {
    const invalidPayloads = [
      { email: 'not-an-email', password: 'password123' },
      { email: 'short@example.com', password: '1234567' },
      { email: 'long@example.com', password: 'a'.repeat(129) },
      { email: 'missing@example.com' },
      { email: 'evil@example.com', password: 'password123', role: 'admin' },
    ];
    for (const payload of invalidPayloads) {
      const res = await request(app.getHttpServer())
        .post('/auth/register')
        .send(payload);
      expect(res.status).toBe(400);
      const body = res.body as ErrorBody;
      expect(body.statusCode).toBe(400);
      expect(body.error).toBe('Bad Request');
    }
    expect(await dataSource.getRepository(User).count()).toBe(0);
  });

  it('POST /auth/login returns 200 with tokens for valid credentials', async () => {
    const registered = await registerUser('login@example.com', 'password123');
    const res = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'login@example.com', password: 'password123' });
    expect(res.status).toBe(200);
    const body = res.body as AuthTokensResponse;
    expect(body.accessToken).toBeTruthy();
    expect(body.refreshToken).toBeTruthy();
    expect(body.refreshToken).not.toBe(registered.refreshToken);
    const jwtService = await jwt();
    const payload = await jwtService.verifyAsync<AccessTokenPayload>(
      body.accessToken,
    );
    expect(payload.sub).toBe(registered.user.id);
    expect(payload.email).toBe('login@example.com');
    expect(payload.role).toBe(UserRole.CUSTOMER);
    expect(payload.type).toBe('access');
  });

  it('POST /auth/login returns the same generic 401 for wrong password and unknown email', async () => {
    await registerUser('user@example.com', 'password123');
    const wrong = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'user@example.com', password: 'wrongpass' });
    const unknown = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'no@example.com', password: 'wrongpass' });
    const shortWrong = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'user@example.com', password: 'x' });

    const expected: ErrorBody = {
      statusCode: 401,
      message: 'Invalid credentials',
      error: 'Unauthorized',
    };
    for (const res of [wrong, unknown, shortWrong]) {
      expect(res.status).toBe(401);
      expect(res.body as ErrorBody).toEqual(expected);
    }
    expect(JSON.stringify(wrong.body)).toBe(JSON.stringify(unknown.body));
    for (const res of [wrong, unknown]) {
      const body = res.body as Record<string, unknown>;
      expect(body).not.toHaveProperty('accessToken');
      expect(body).not.toHaveProperty('refreshToken');
    }
  });

  it('GET /auth/me returns the current user for a valid access token', async () => {
    const reg = await registerUser('me@example.com', 'password123');
    const me = await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', authHeader(reg.accessToken));
    expect(me.status).toBe(200);
    const body = me.body as PublicUser;
    expect(body).toEqual({
      id: reg.user.id,
      email: 'me@example.com',
      role: UserRole.CUSTOMER,
      createdAt: reg.user.createdAt,
    });
    expect(Object.keys(body).sort()).toEqual([
      'createdAt',
      'email',
      'id',
      'role',
    ]);
    expect(JSON.stringify(body)).not.toContain('passwordHash');

    const noHeader = await request(app.getHttpServer()).get('/auth/me');
    const badToken = await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', 'Bearer not-a-token');
    const refreshAsBearer = await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', authHeader(reg.refreshToken));
    for (const res of [noHeader, badToken, refreshAsBearer]) {
      expect(res.status).toBe(401);
      expect(res.body as ErrorBody).toEqual(INVALID_ACCESS_BODY);
    }
  });

  it('GET /auth/me reflects a role change and rejects a deleted user', async () => {
    const reg = await registerUser('role@example.com', 'password123');
    const users = dataSource.getRepository(User);
    await users.update({ id: reg.user.id }, { role: UserRole.ADMIN });
    const me = await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', authHeader(reg.accessToken));
    expect(me.status).toBe(200);
    expect((me.body as PublicUser).role).toBe(UserRole.ADMIN);

    const relogin = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'role@example.com', password: 'password123' });
    expect(relogin.status).toBe(200);
    const jwtService = await jwt();
    const payload = await jwtService.verifyAsync<AccessTokenPayload>(
      (relogin.body as AuthTokensResponse).accessToken,
    );
    expect(payload.role).toBe(UserRole.ADMIN);

    await users.delete({ id: reg.user.id });
    const deleted = await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', authHeader(reg.accessToken));
    expect(deleted.status).toBe(401);
    expect(deleted.body as ErrorBody).toEqual(INVALID_ACCESS_BODY);
    expect(await dataSource.getRepository(RefreshToken).count()).toBe(0);
  });

  it('POST /auth/refresh rotates the token pair and rejects replay', async () => {
    const reg = await registerUser('refresh@example.com', 'password123');
    const oldRefresh = reg.refreshToken;
    const refreshed = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: oldRefresh });
    expect(refreshed.status).toBe(200);
    const newPair = refreshed.body as AuthTokensResponse;
    expect(newPair.refreshToken).not.toBe(oldRefresh);
    expect(newPair.accessToken).toBeTruthy();
    expect(newPair.user).toEqual(reg.user);

    const tokens = dataSource.getRepository(RefreshToken);
    const oldRow = await tokens.findOneOrFail({
      where: { tokenHash: sha256(oldRefresh) },
    });
    expect(oldRow.revokedAt).not.toBeNull();
    const newRow = await tokens.findOneOrFail({
      where: { tokenHash: sha256(newPair.refreshToken) },
    });
    expect(newRow.revokedAt).toBeNull();
    expect(await tokens.count({ where: { userId: reg.user.id } })).toBe(2);

    const replay = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: oldRefresh });
    expect(replay.status).toBe(401);
    expect(replay.body as ErrorBody).toEqual(INVALID_REFRESH_BODY);
    const revokedNewRow = await tokens.findOneOrFail({
      where: { tokenHash: sha256(newPair.refreshToken) },
    });
    expect(revokedNewRow.revokedAt).not.toBeNull();
    expect(
      await tokens.count({
        where: { userId: reg.user.id, revokedAt: IsNull() },
      }),
    ).toBe(0);
    const refreshAfterReplay = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: newPair.refreshToken });
    expect(refreshAfterReplay.status).toBe(401);

    const reg2 = await registerUser('multi@example.com', 'password123');
    const login2 = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'multi@example.com', password: 'password123' });
    expect(login2.status).toBe(200);
    const secondSession = login2.body as AuthTokensResponse;
    const rotated2 = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: reg2.refreshToken });
    expect(rotated2.status).toBe(200);
    const rotatedPair = rotated2.body as AuthTokensResponse;
    const replay2 = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: reg2.refreshToken });
    expect(replay2.status).toBe(401);
    const secondRow = await tokens.findOneOrFail({
      where: { tokenHash: sha256(secondSession.refreshToken) },
    });
    const rotatedRow = await tokens.findOneOrFail({
      where: { tokenHash: sha256(rotatedPair.refreshToken) },
    });
    expect(secondRow.revokedAt).not.toBeNull();
    expect(rotatedRow.revokedAt).not.toBeNull();
    const refreshSecondAfter = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: secondSession.refreshToken });
    expect(refreshSecondAfter.status).toBe(401);
  });

  it('POST /auth/refresh validates the body and rejects unknown tokens', async () => {
    const empty = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({});
    expect(empty.status).toBe(400);
    const unknown = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: 'unknown-token' });
    expect(unknown.status).toBe(401);
    expect(unknown.body as ErrorBody).toEqual(INVALID_REFRESH_BODY);
  });

  it('POST /auth/logout returns 204 and revokes only that session', async () => {
    const sessionA = await registerUser('logout@example.com', 'password123');
    const loginRes = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email: 'logout@example.com', password: 'password123' });
    expect(loginRes.status).toBe(200);
    const sessionB = loginRes.body as AuthTokensResponse;
    const tokens = dataSource.getRepository(RefreshToken);

    const logoutA = await request(app.getHttpServer())
      .post('/auth/logout')
      .send({ refreshToken: sessionA.refreshToken });
    expect(logoutA.status).toBe(204);
    expect(logoutA.text).toBe('');
    const rowA = await tokens.findOneOrFail({
      where: { tokenHash: sha256(sessionA.refreshToken) },
    });
    const rowB = await tokens.findOneOrFail({
      where: { tokenHash: sha256(sessionB.refreshToken) },
    });
    expect(rowA.revokedAt).not.toBeNull();
    expect(rowB.revokedAt).toBeNull();

    const refreshB = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: sessionB.refreshToken });
    expect(refreshB.status).toBe(200);
    const newB = refreshB.body as AuthTokensResponse;

    const logoutAAgain = await request(app.getHttpServer())
      .post('/auth/logout')
      .send({ refreshToken: sessionA.refreshToken });
    expect(logoutAAgain.status).toBe(204);
    const logoutUnknown = await request(app.getHttpServer())
      .post('/auth/logout')
      .send({ refreshToken: 'unknown-token' });
    expect(logoutUnknown.status).toBe(204);
    const logoutEmpty = await request(app.getHttpServer())
      .post('/auth/logout')
      .send({});
    expect(logoutEmpty.status).toBe(400);

    const refreshLoggedOutA = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: sessionA.refreshToken });
    expect(refreshLoggedOutA.status).toBe(401);
    expect(refreshLoggedOutA.body as ErrorBody).toEqual(INVALID_REFRESH_BODY);
    const newBRow = await tokens.findOneOrFail({
      where: { tokenHash: sha256(newB.refreshToken) },
    });
    expect(newBRow.revokedAt).not.toBeNull();
    const refreshBAfter = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: newB.refreshToken });
    expect(refreshBAfter.status).toBe(401);
  });

  it('env-seeded admin bootstraps through AppModule and stays idempotent', async () => {
    const originalDatabasePath = process.env.DATABASE_PATH;
    const originalAdminEmail = process.env.ADMIN_EMAIL;
    const originalAdminPassword = process.env.ADMIN_PASSWORD;
    const adminDbPath = join(
      tmpdir(),
      `af-local1-admin-${randomUUID()}.sqlite`,
    );
    let adminApp: INestApplication<App> | undefined;

    try {
      const migrationDataSource = new DataSource(
        buildDataSourceOptions({ databasePath: adminDbPath }),
      );
      await migrationDataSource.initialize();
      await migrationDataSource.runMigrations();
      await migrationDataSource.destroy();

      process.env.DATABASE_PATH = adminDbPath;
      process.env.ADMIN_EMAIL = 'Admin@Example.com';
      process.env.ADMIN_PASSWORD = 'AdminPass123';

      // Fresh module registry so AppModule's ConfigModule.forRoot re-validates
      // the overridden env instead of the :memory: values loaded at import.
      jest.resetModules();
      const { Test: FreshTest } =
        jest.requireActual<typeof import('@nestjs/testing')>('@nestjs/testing');
      const { AppModule: FreshAppModule } =
        jest.requireActual<typeof import('../src/app.module')>(
          '../src/app.module',
        );
      const { DataSource: FreshDataSource } =
        jest.requireActual<typeof import('typeorm')>('typeorm');
      const { User: FreshUser } = jest.requireActual<
        typeof import('../src/auth/entities/user.entity')
      >('../src/auth/entities/user.entity');
      const { JwtService: FreshJwtService } =
        jest.requireActual<typeof import('@nestjs/jwt')>('@nestjs/jwt');

      const bootAdminApp = async (): Promise<INestApplication<App>> => {
        const moduleFixture = await FreshTest.createTestingModule({
          imports: [FreshAppModule],
        }).compile();
        const bootedApp = moduleFixture.createNestApplication();
        await bootedApp.init();
        return bootedApp;
      };

      adminApp = await bootAdminApp();
      const freshDataSource = adminApp.get(FreshDataSource);
      const users = freshDataSource.getRepository(FreshUser);
      expect(await users.count()).toBe(1);

      const login = await request(adminApp.getHttpServer())
        .post('/auth/login')
        .send({ email: 'admin@example.com', password: 'AdminPass123' });
      expect(login.status).toBe(200);
      const loginBody = login.body as AuthTokensResponse;
      const freshJwt = adminApp.get(FreshJwtService, { strict: false });
      const payload = await freshJwt.verifyAsync<AccessTokenPayload>(
        loginBody.accessToken,
      );
      expect(payload.role).toBe(UserRole.ADMIN);
      const me = await request(adminApp.getHttpServer())
        .get('/auth/me')
        .set('Authorization', authHeader(loginBody.accessToken));
      expect(me.status).toBe(200);
      expect((me.body as PublicUser).role).toBe(UserRole.ADMIN);
      await adminApp.close();
      adminApp = undefined;

      adminApp = await bootAdminApp();
      const usersAfterRestart = adminApp
        .get(FreshDataSource)
        .getRepository(FreshUser);
      expect(await usersAfterRestart.count()).toBe(1);
      const loginAfterRestart = await request(adminApp.getHttpServer())
        .post('/auth/login')
        .send({ email: 'admin@example.com', password: 'AdminPass123' });
      expect(loginAfterRestart.status).toBe(200);
      expect((loginAfterRestart.body as AuthTokensResponse).user.role).toBe(
        UserRole.ADMIN,
      );
    } finally {
      if (adminApp) {
        await adminApp.close();
      }
      for (const suffix of ['', '-journal', '-wal', '-shm']) {
        rmSync(`${adminDbPath}${suffix}`, { force: true });
      }
      restoreEnv('DATABASE_PATH', originalDatabasePath);
      restoreEnv('ADMIN_EMAIL', originalAdminEmail);
      restoreEnv('ADMIN_PASSWORD', originalAdminPassword);
    }
  });
});
