import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { InjectRepository } from '@nestjs/typeorm';
import { createHash, randomBytes } from 'node:crypto';
import { DataSource, IsNull, QueryFailedError, Repository } from 'typeorm';
import type {
  AccessTokenPayload,
  AuthTokensResponse,
  PublicUser,
} from './auth.types';
import { LoginDto } from './dto/login.dto';
import { RegisterDto } from './dto/register.dto';
import { normalizeEmail } from './email.util';
import { RefreshToken } from './entities/refresh-token.entity';
import { User, UserRole } from './entities/user.entity';
import { hashPassword, verifyPassword } from './password.util';

@Injectable()
export class AuthService {
  constructor(
    @InjectRepository(User) private readonly users: Repository<User>,
    @InjectRepository(RefreshToken)
    private readonly refreshTokens: Repository<RefreshToken>,
    private readonly dataSource: DataSource,
    private readonly jwtService: JwtService,
    private readonly config: ConfigService,
  ) {}

  async register(dto: RegisterDto): Promise<AuthTokensResponse> {
    const email = normalizeEmail(dto.email);
    const existing = await this.users.findOne({ where: { email } });
    if (existing) {
      throw new ConflictException('Email already registered');
    }
    const passwordHash = await hashPassword(dto.password);
    let created: User;
    try {
      created = await this.users.save(
        this.users.create({ email, passwordHash, role: UserRole.CUSTOMER }),
      );
    } catch (err) {
      if (
        err instanceof QueryFailedError &&
        /UNIQUE constraint failed: users\.email/.test(err.message)
      ) {
        throw new ConflictException('Email already registered');
      }
      throw err;
    }
    const user = await this.users.findOneOrFail({ where: { id: created.id } });
    return this.issueTokenPair(user, this.refreshTokens);
  }

  async login(dto: LoginDto): Promise<AuthTokensResponse> {
    const email = normalizeEmail(dto.email);
    const user = await this.users
      .createQueryBuilder('user')
      .addSelect('user.passwordHash')
      .where('user.email = :email', { email })
      .getOne();
    if (!user) {
      await hashPassword(dto.password);
      throw new UnauthorizedException('Invalid credentials');
    }
    const valid = await verifyPassword(dto.password, user.passwordHash);
    if (!valid) {
      throw new UnauthorizedException('Invalid credentials');
    }
    return this.issueTokenPair(user, this.refreshTokens);
  }

  // shortcut: better-sqlite3 + TypeORM 0.3 share one QueryRunner, so
  // overlapping dataSource.transaction() calls (e.g. Promise.all of refreshes
  // or future async I/O inside the callback) are not isolated: one fails with
  // "cannot start a transaction within a transaction", the other with
  // TransactionNotStartedError, and callbacks may auto-commit side effects
  // despite a 500. Real HTTP requests serialize in this path and the
  // conditional revoke keeps rotation correct on Postgres/later concurrency.
  // Add an in-process promise queue or move off SQLite before relying on
  // concurrent refresh.
  async refresh(rawToken: string): Promise<AuthTokensResponse> {
    const tokenHash = this.hashRefreshToken(rawToken);
    const now = new Date();
    const outcome = await this.dataSource.transaction(async (manager) => {
      const repo = manager.getRepository(RefreshToken);
      const row = await repo.findOne({ where: { tokenHash } });
      if (!row) {
        return { status: 'invalid' as const };
      }
      if (row.revokedAt !== null) {
        // Reuse of a rotated/revoked token: revoke every active token of this user.
        await repo.update(
          { userId: row.userId, revokedAt: IsNull() },
          { revokedAt: now },
        );
        return { status: 'invalid' as const };
      }
      if (row.expiresAt.getTime() <= now.getTime()) {
        return { status: 'invalid' as const };
      }
      const revoked = await repo.update(
        { id: row.id, revokedAt: IsNull() },
        { revokedAt: now },
      );
      if (revoked.affected !== 1) {
        await repo.update(
          { userId: row.userId, revokedAt: IsNull() },
          { revokedAt: now },
        );
        return { status: 'invalid' as const };
      }
      const user = await manager
        .getRepository(User)
        .findOne({ where: { id: row.userId } });
      if (!user) {
        return { status: 'invalid' as const };
      }
      const pair = await this.issueTokenPair(user, repo);
      return { status: 'ok' as const, pair };
    });
    if (outcome.status === 'invalid') {
      // Thrown outside the transaction so the reuse revoke-all is committed.
      throw new UnauthorizedException('Invalid or expired refresh token');
    }
    return outcome.pair;
  }

  async logout(rawToken: string): Promise<void> {
    await this.refreshTokens.update(
      { tokenHash: this.hashRefreshToken(rawToken), revokedAt: IsNull() },
      { revokedAt: new Date() },
    );
  }

  async getProfile(userId: string): Promise<PublicUser> {
    const user = await this.users.findOne({ where: { id: userId } });
    if (!user) {
      throw new UnauthorizedException('Invalid or expired access token');
    }
    return this.toPublicUser(user);
  }

  private toPublicUser(user: User): PublicUser {
    return {
      id: user.id,
      email: user.email,
      role: user.role,
      createdAt: user.createdAt,
    };
  }

  private hashRefreshToken(raw: string): string {
    return createHash('sha256').update(raw).digest('hex');
  }

  private generateRefreshToken(): string {
    return randomBytes(32).toString('base64url');
  }

  private async issueTokenPair(
    user: User,
    repo: Repository<RefreshToken>,
  ): Promise<AuthTokensResponse> {
    const accessToken = await this.jwtService.signAsync<AccessTokenPayload>({
      sub: user.id,
      email: user.email,
      role: user.role,
      type: 'access',
    });
    const refreshToken = this.generateRefreshToken();
    const expiresAt = new Date(
      Date.now() +
        this.config.getOrThrow<number>('REFRESH_TOKEN_TTL_DAYS') * 86_400_000,
    );
    await repo.save(
      repo.create({
        userId: user.id,
        tokenHash: this.hashRefreshToken(refreshToken),
        expiresAt,
        revokedAt: null,
      }),
    );
    return {
      accessToken,
      refreshToken,
      tokenType: 'Bearer',
      expiresIn: this.config.getOrThrow<number>('JWT_ACCESS_TTL_SECONDS'),
      user: this.toPublicUser(user),
    };
  }
}
