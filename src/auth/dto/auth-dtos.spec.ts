import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';
import { LoginDto } from './login.dto';
import { RefreshTokenDto } from './refresh-token.dto';
import { RegisterDto } from './register.dto';

async function errorsFor<T extends object>(
  cls: new () => T,
  payload: Record<string, unknown>,
) {
  const instance = plainToInstance(cls, payload);
  return validate(instance, {
    whitelist: true,
    forbidNonWhitelisted: true,
  });
}

describe('auth DTOs', () => {
  describe('RegisterDto', () => {
    it('accepts a valid email and 8-128 char password', async () => {
      expect(
        await errorsFor(RegisterDto, {
          email: 'user@example.com',
          password: 'password123',
        }),
      ).toHaveLength(0);
      expect(
        await errorsFor(RegisterDto, {
          email: 'user@example.com',
          password: 'a'.repeat(128),
        }),
      ).toHaveLength(0);
    });

    it('rejects an invalid email', async () => {
      expect(
        await errorsFor(RegisterDto, {
          email: 'not-an-email',
          password: 'password123',
        }),
      ).not.toHaveLength(0);
    });

    it('rejects a 7-char password and a 129-char password', async () => {
      expect(
        await errorsFor(RegisterDto, {
          email: 'user@example.com',
          password: 'a'.repeat(7),
        }),
      ).not.toHaveLength(0);
      expect(
        await errorsFor(RegisterDto, {
          email: 'user@example.com',
          password: 'a'.repeat(129),
        }),
      ).not.toHaveLength(0);
    });

    it('rejects extra properties such as role', async () => {
      expect(
        await errorsFor(RegisterDto, {
          email: 'user@example.com',
          password: 'password123',
          role: 'admin',
        }),
      ).not.toHaveLength(0);
    });
  });

  describe('LoginDto', () => {
    it('accepts a valid email and short non-empty password', async () => {
      expect(
        await errorsFor(LoginDto, {
          email: 'user@example.com',
          password: 'x',
        }),
      ).toHaveLength(0);
    });

    it('rejects an empty password', async () => {
      expect(
        await errorsFor(LoginDto, { email: 'user@example.com', password: '' }),
      ).not.toHaveLength(0);
    });

    it('rejects a password longer than 128 chars', async () => {
      expect(
        await errorsFor(LoginDto, {
          email: 'user@example.com',
          password: 'a'.repeat(129),
        }),
      ).not.toHaveLength(0);
    });

    it('rejects an invalid email', async () => {
      expect(
        await errorsFor(LoginDto, {
          email: 'not-an-email',
          password: 'password123',
        }),
      ).not.toHaveLength(0);
    });

    it('rejects an extra property', async () => {
      expect(
        await errorsFor(LoginDto, {
          email: 'user@example.com',
          password: 'password123',
          role: 'admin',
        }),
      ).not.toHaveLength(0);
    });
  });

  describe('RefreshTokenDto', () => {
    it('accepts a non-empty string up to 512 chars', async () => {
      expect(
        await errorsFor(RefreshTokenDto, { refreshToken: 'a'.repeat(512) }),
      ).toHaveLength(0);
    });

    it('rejects a missing, empty, or non-string token', async () => {
      expect(await errorsFor(RefreshTokenDto, {})).not.toHaveLength(0);
      expect(
        await errorsFor(RefreshTokenDto, { refreshToken: '' }),
      ).not.toHaveLength(0);
      expect(
        await errorsFor(RefreshTokenDto, { refreshToken: 123 }),
      ).not.toHaveLength(0);
    });

    it('rejects a 513-char token', async () => {
      expect(
        await errorsFor(RefreshTokenDto, { refreshToken: 'a'.repeat(513) }),
      ).not.toHaveLength(0);
    });
  });
});
