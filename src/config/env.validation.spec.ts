import { validateEnv } from './env.validation';

const SECRET = 'a'.repeat(32);

describe('validateEnv', () => {
  it('returns defaults when only JWT_ACCESS_SECRET is set', () => {
    const env = validateEnv({ JWT_ACCESS_SECRET: SECRET });
    expect(env.JWT_ACCESS_TTL_SECONDS).toBe(900);
    expect(env.REFRESH_TOKEN_TTL_DAYS).toBe(7);
    expect(env.DATABASE_PATH).toBe('data/dev.sqlite');
  });

  it('empty-string values fall back to defaults', () => {
    const env = validateEnv({
      JWT_ACCESS_SECRET: SECRET,
      JWT_ACCESS_TTL_SECONDS: '',
      REFRESH_TOKEN_TTL_DAYS: '',
      DATABASE_PATH: '',
    });
    expect(env.JWT_ACCESS_TTL_SECONDS).toBe(900);
    expect(env.REFRESH_TOKEN_TTL_DAYS).toBe(7);
    expect(env.DATABASE_PATH).toBe('data/dev.sqlite');
  });

  it('parses numeric env values and keeps other keys', () => {
    const env = validateEnv({
      JWT_ACCESS_SECRET: SECRET,
      JWT_ACCESS_TTL_SECONDS: '600',
      REFRESH_TOKEN_TTL_DAYS: '30',
      DATABASE_PATH: 'custom/db.sqlite',
      OTHER_KEY: 'kept',
    });
    expect(env.JWT_ACCESS_TTL_SECONDS).toBe(600);
    expect(env.REFRESH_TOKEN_TTL_DAYS).toBe(30);
    expect(env.DATABASE_PATH).toBe('custom/db.sqlite');
    expect(env.OTHER_KEY).toBe('kept');
  });

  it('throws when JWT_ACCESS_SECRET is missing', () => {
    expect(() => validateEnv({})).toThrow(
      'JWT_ACCESS_SECRET must be set and at least 32 characters long',
    );
  });

  it('throws when JWT_ACCESS_SECRET is shorter than 32 chars', () => {
    expect(() => validateEnv({ JWT_ACCESS_SECRET: 'a'.repeat(31) })).toThrow(
      'JWT_ACCESS_SECRET must be set and at least 32 characters long',
    );
    expect(() => validateEnv({ JWT_ACCESS_SECRET: '   ' })).toThrow(
      'JWT_ACCESS_SECRET must be set and at least 32 characters long',
    );
  });

  it('measures JWT_ACCESS_SECRET length after trimming', () => {
    expect(() =>
      validateEnv({ JWT_ACCESS_SECRET: ` ${'a'.repeat(32)} ` }),
    ).not.toThrow();
    expect(() =>
      validateEnv({ JWT_ACCESS_SECRET: `  ${'a'.repeat(30)}` }),
    ).toThrow('JWT_ACCESS_SECRET must be set and at least 32 characters long');
  });

  it.each(['abc', '0', '-5', '1.5'])(
    'throws for invalid JWT_ACCESS_TTL_SECONDS (%s)',
    (value) => {
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          JWT_ACCESS_TTL_SECONDS: value,
        }),
      ).toThrow(/JWT_ACCESS_TTL_SECONDS/);
    },
  );

  it.each(['0', 'abc'])(
    'throws for invalid REFRESH_TOKEN_TTL_DAYS (%s)',
    (value) => {
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          REFRESH_TOKEN_TTL_DAYS: value,
        }),
      ).toThrow(/REFRESH_TOKEN_TTL_DAYS/);
    },
  );

  it('accepts :memory: as DATABASE_PATH', () => {
    const env = validateEnv({
      JWT_ACCESS_SECRET: SECRET,
      DATABASE_PATH: ':memory:',
    });
    expect(env.DATABASE_PATH).toBe(':memory:');
  });

  describe('admin bootstrap env pair', () => {
    it('defaults ADMIN_EMAIL and ADMIN_PASSWORD to empty strings when unset', () => {
      const env = validateEnv({ JWT_ACCESS_SECRET: SECRET });
      expect(env.ADMIN_EMAIL).toBe('');
      expect(env.ADMIN_PASSWORD).toBe('');
    });

    it('treats empty or whitespace-only ADMIN_EMAIL as unset', () => {
      expect(
        validateEnv({ JWT_ACCESS_SECRET: SECRET, ADMIN_EMAIL: '' }).ADMIN_EMAIL,
      ).toBe('');
      expect(
        validateEnv({ JWT_ACCESS_SECRET: SECRET, ADMIN_EMAIL: '   ' })
          .ADMIN_EMAIL,
      ).toBe('');
    });

    it('throws when only ADMIN_EMAIL is set', () => {
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
        }),
      ).toThrow('ADMIN_EMAIL and ADMIN_PASSWORD must be set together');
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
          ADMIN_PASSWORD: '',
        }),
      ).toThrow('ADMIN_EMAIL and ADMIN_PASSWORD must be set together');
    });

    it('throws when only ADMIN_PASSWORD is set', () => {
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_PASSWORD: 'AdminPass123',
        }),
      ).toThrow('ADMIN_EMAIL and ADMIN_PASSWORD must be set together');
    });

    it('normalises ADMIN_EMAIL (trim + lowercase) and keeps ADMIN_PASSWORD as-is', () => {
      const env = validateEnv({
        JWT_ACCESS_SECRET: SECRET,
        ADMIN_EMAIL: ' Admin@Example.com ',
        ADMIN_PASSWORD: ' AdminPass123 ',
      });
      expect(env.ADMIN_EMAIL).toBe('admin@example.com');
      expect(env.ADMIN_PASSWORD).toBe(' AdminPass123 ');
    });

    it('throws for an invalid ADMIN_EMAIL', () => {
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'not-an-email',
          ADMIN_PASSWORD: 'AdminPass123',
        }),
      ).toThrow('ADMIN_EMAIL must be a valid email address');

      const longEmail = `${'a'.repeat(243)}@example.com`;
      expect(longEmail.length).toBe(255);
      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: longEmail,
          ADMIN_PASSWORD: 'AdminPass123',
        }),
      ).toThrow('ADMIN_EMAIL must be a valid email address');
    });

    it('throws for ADMIN_PASSWORD shorter than 8 or longer than 128 without exposing the value', () => {
      let shortMessage = '';
      try {
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
          ADMIN_PASSWORD: 'Short12',
        });
      } catch (err) {
        shortMessage = (err as Error).message;
      }
      expect(shortMessage).toBe('ADMIN_PASSWORD must be 8-128 characters long');
      expect(shortMessage).not.toContain('Short12');

      const longPassword = `LongPass-${'x'.repeat(125)}`;
      expect(longPassword.length).toBe(134);
      let longMessage = '';
      try {
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
          ADMIN_PASSWORD: longPassword,
        });
      } catch (err) {
        longMessage = (err as Error).message;
      }
      expect(longMessage).toBe('ADMIN_PASSWORD must be 8-128 characters long');
      expect(longMessage).not.toContain(longPassword);

      expect(() =>
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
          ADMIN_PASSWORD: 'p'.repeat(129),
        }),
      ).toThrow('ADMIN_PASSWORD must be 8-128 characters long');
    });

    it('accepts boundary lengths 8 and 128', () => {
      expect(
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
          ADMIN_PASSWORD: '12345678',
        }).ADMIN_PASSWORD,
      ).toBe('12345678');

      const password128 = 'p'.repeat(128);
      expect(
        validateEnv({
          JWT_ACCESS_SECRET: SECRET,
          ADMIN_EMAIL: 'admin@example.com',
          ADMIN_PASSWORD: password128,
        }).ADMIN_PASSWORD,
      ).toBe(password128);
    });
  });
});
