import { isEmail } from 'class-validator';
import { normalizeEmail } from '../auth/email.util';

export interface Env {
  JWT_ACCESS_SECRET: string;
  JWT_ACCESS_TTL_SECONDS: number;
  REFRESH_TOKEN_TTL_DAYS: number;
  DATABASE_PATH: string;
  ADMIN_EMAIL: string; // normalised (trim + lowercase); '' when disabled
  ADMIN_PASSWORD: string; // raw; '' when disabled
}

function parsePositiveInt(
  value: unknown,
  name: string,
  defaultValue: number,
): number {
  if (value === undefined || value === null || value === '') {
    return defaultValue;
  }
  if (typeof value !== 'string' || !/^\d+$/.test(value) || Number(value) <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }
  return Number(value);
}

export function validateEnv(
  config: Record<string, unknown>,
): Env & Record<string, unknown> {
  const secret = config.JWT_ACCESS_SECRET;
  if (typeof secret !== 'string' || secret.trim().length < 32) {
    throw new Error(
      'JWT_ACCESS_SECRET must be set and at least 32 characters long',
    );
  }

  const jwtAccessTtlSeconds = parsePositiveInt(
    config.JWT_ACCESS_TTL_SECONDS,
    'JWT_ACCESS_TTL_SECONDS',
    900,
  );
  const refreshTokenTtlDays = parsePositiveInt(
    config.REFRESH_TOKEN_TTL_DAYS,
    'REFRESH_TOKEN_TTL_DAYS',
    7,
  );
  const databasePath =
    typeof config.DATABASE_PATH === 'string' && config.DATABASE_PATH !== ''
      ? config.DATABASE_PATH
      : 'data/dev.sqlite';

  const rawEmail =
    typeof config.ADMIN_EMAIL === 'string' ? config.ADMIN_EMAIL.trim() : '';
  const rawPassword =
    typeof config.ADMIN_PASSWORD === 'string' ? config.ADMIN_PASSWORD : '';
  let adminEmail = '';
  let adminPassword = '';
  if (rawEmail || rawPassword) {
    if (!rawEmail || !rawPassword) {
      throw new Error('ADMIN_EMAIL and ADMIN_PASSWORD must be set together');
    }
    const normalizedEmail = normalizeEmail(rawEmail);
    if (normalizedEmail.length > 254 || !isEmail(normalizedEmail)) {
      throw new Error('ADMIN_EMAIL must be a valid email address');
    }
    if (rawPassword.length < 8 || rawPassword.length > 128) {
      throw new Error('ADMIN_PASSWORD must be 8-128 characters long');
    }
    adminEmail = normalizedEmail;
    adminPassword = rawPassword;
  }

  return {
    ...config,
    JWT_ACCESS_SECRET: secret,
    JWT_ACCESS_TTL_SECONDS: jwtAccessTtlSeconds,
    REFRESH_TOKEN_TTL_DAYS: refreshTokenTtlDays,
    DATABASE_PATH: databasePath,
    ADMIN_EMAIL: adminEmail,
    ADMIN_PASSWORD: adminPassword,
  };
}
