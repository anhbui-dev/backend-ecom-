import { ExecutionContext, UnauthorizedException } from '@nestjs/common';
import { JwtModule, JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import type { AccessTokenPayload, AuthenticatedUser } from '../auth.types';
import { UserRole } from '../entities/user.entity';
import { JwtAuthGuard } from './jwt-auth.guard';

const TEST_SECRET = 'jwt-guard-test-secret-jwt-guard-test-secret';
const INVALID_MESSAGE = 'Invalid or expired access token';
const VALID_PAYLOAD: AccessTokenPayload = {
  sub: 'user-1',
  email: 'user@example.com',
  role: UserRole.CUSTOMER,
  type: 'access',
};

interface FakeRequest {
  headers: Record<string, string>;
  user?: AuthenticatedUser;
}

function contextFor(authorization?: string): {
  context: ExecutionContext;
  request: FakeRequest;
} {
  const request: FakeRequest = {
    headers: authorization === undefined ? {} : { authorization },
  };
  const context = {
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
  return { context, request };
}

describe('JwtAuthGuard', () => {
  let guard: JwtAuthGuard;
  let jwtService: JwtService;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [
        JwtModule.register({
          secret: TEST_SECRET,
          signOptions: { expiresIn: 900, algorithm: 'HS256' },
          verifyOptions: { algorithms: ['HS256'] },
        }),
      ],
    }).compile();
    jwtService = moduleRef.get(JwtService);
    guard = new JwtAuthGuard(jwtService);
  });

  async function expectUnauthorized(context: ExecutionContext): Promise<void> {
    await expect(guard.canActivate(context)).rejects.toThrow(
      new UnauthorizedException(INVALID_MESSAGE),
    );
  }

  it('rejects a missing Authorization header', async () => {
    const { context, request } = contextFor();
    await expectUnauthorized(context);
    expect(request.user).toBeUndefined();
  });

  it('rejects a non-Bearer scheme and an empty Bearer token', async () => {
    const validToken = await jwtService.signAsync(VALID_PAYLOAD);
    for (const header of [
      'Basic abc',
      'bearer abc',
      'Bearer ',
      'Bearer    ',
      'Token abc',
      `BearerX${validToken}`,
      `Bearer\t${validToken}`,
      ` Bearer ${validToken}`,
    ]) {
      const { context, request } = contextFor(header);
      await expectUnauthorized(context);
      expect(request.user).toBeUndefined();
    }
  });

  it('rejects a malformed or wrong-secret token', async () => {
    const wrongSecretJwt = new JwtService({
      secret: 'another-secret-another-secret-another',
      signOptions: { expiresIn: 900, algorithm: 'HS256' },
    });
    const wrongSecretToken = await wrongSecretJwt.signAsync(VALID_PAYLOAD);
    const hs512Jwt = new JwtService({
      secret: TEST_SECRET,
      signOptions: { expiresIn: 900, algorithm: 'HS512' },
    });
    const hs512Token = await hs512Jwt.signAsync(VALID_PAYLOAD);

    for (const token of ['not-a-jwt', wrongSecretToken, hs512Token]) {
      const { context, request } = contextFor(`Bearer ${token}`);
      await expectUnauthorized(context);
      expect(request.user).toBeUndefined();
    }
  });

  it('rejects an expired token', async () => {
    const expiredJwt = new JwtService({
      secret: TEST_SECRET,
      signOptions: { expiresIn: -1, algorithm: 'HS256' },
    });
    const token = await expiredJwt.signAsync(VALID_PAYLOAD);
    const { context, request } = contextFor(`Bearer ${token}`);
    await expectUnauthorized(context);
    expect(request.user).toBeUndefined();
  });

  it('rejects a token with type other than access', async () => {
    const token = await jwtService.signAsync({
      ...VALID_PAYLOAD,
      type: 'refresh',
    });
    const { context, request } = contextFor(`Bearer ${token}`);
    await expectUnauthorized(context);
    expect(request.user).toBeUndefined();
  });

  it('rejects a token with missing claims or an unknown role', async () => {
    const invalidPayloads: Record<string, unknown>[] = [
      {
        email: 'user@example.com',
        role: UserRole.CUSTOMER,
        type: 'access',
      },
      {
        sub: '',
        email: 'user@example.com',
        role: UserRole.CUSTOMER,
        type: 'access',
      },
      { sub: 'user-1', role: UserRole.CUSTOMER, type: 'access' },
      {
        sub: 123,
        email: 'user@example.com',
        role: UserRole.CUSTOMER,
        type: 'access',
      },
      {
        sub: 'user-1',
        email: 123,
        role: UserRole.CUSTOMER,
        type: 'access',
      },
      {
        sub: 'user-1',
        email: 'user@example.com',
        role: 'root',
        type: 'access',
      },
    ];
    for (const payload of invalidPayloads) {
      const token = await jwtService.signAsync(payload);
      const { context, request } = contextFor(`Bearer ${token}`);
      await expectUnauthorized(context);
      expect(request.user).toBeUndefined();
    }
  });

  it('accepts a valid access token', async () => {
    const token = await jwtService.signAsync(VALID_PAYLOAD);
    const { context, request } = contextFor(`Bearer ${token}`);
    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(request.user).toEqual({
      id: VALID_PAYLOAD.sub,
      email: VALID_PAYLOAD.email,
      role: UserRole.CUSTOMER,
    });
  });

  it('accepts a valid access token padded with extra whitespace after the Bearer prefix', async () => {
    const token = await jwtService.signAsync(VALID_PAYLOAD);
    for (const header of [`Bearer  ${token}`, `Bearer ${token} `]) {
      const { context, request } = contextFor(header);
      await expect(guard.canActivate(context)).resolves.toBe(true);
      expect(request.user).toEqual({
        id: VALID_PAYLOAD.sub,
        email: VALID_PAYLOAD.email,
        role: VALID_PAYLOAD.role,
      });
    }
  });
});
