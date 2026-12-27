import { RequestMethod } from '@nestjs/common';
import {
  HTTP_CODE_METADATA,
  METHOD_METADATA,
  PATH_METADATA,
} from '@nestjs/common/constants';
import type { AuthTokensResponse, PublicUser } from './auth.types';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { UserRole } from './entities/user.entity';

describe('AuthController', () => {
  const tokens: AuthTokensResponse = {
    accessToken: 'access-token',
    refreshToken: 'refresh-token',
    tokenType: 'Bearer',
    expiresIn: 900,
    user: {
      id: 'user-id',
      email: 'user@example.com',
      role: UserRole.CUSTOMER,
      createdAt: new Date('2026-01-01T00:00:00.000Z'),
    },
  };

  let controller: AuthController;
  let authService: {
    register: jest.Mock;
    login: jest.Mock;
    refresh: jest.Mock;
    logout: jest.Mock;
    getProfile: jest.Mock;
  };

  beforeEach(() => {
    authService = {
      register: jest.fn(),
      login: jest.fn(),
      refresh: jest.fn(),
      logout: jest.fn(),
      getProfile: jest.fn(),
    };
    controller = new AuthController(authService as unknown as AuthService);
  });

  it('register delegates the DTO to AuthService.register', async () => {
    authService.register.mockResolvedValue(tokens);
    const dto = { email: 'user@example.com', password: 'password123' };
    await expect(controller.register(dto)).resolves.toBe(tokens);
    expect(authService.register).toHaveBeenCalledWith(dto);
  });

  it('login delegates the DTO to AuthService.login', async () => {
    authService.login.mockResolvedValue(tokens);
    const dto = { email: 'user@example.com', password: 'password123' };
    await expect(controller.login(dto)).resolves.toBe(tokens);
    expect(authService.login).toHaveBeenCalledWith(dto);
  });

  it('refresh delegates dto.refreshToken to AuthService.refresh', async () => {
    authService.refresh.mockResolvedValue(tokens);
    const dto = { refreshToken: 'refresh-token' };
    await expect(controller.refresh(dto)).resolves.toBe(tokens);
    expect(authService.refresh).toHaveBeenCalledWith('refresh-token');
  });

  it('logout delegates dto.refreshToken to AuthService.logout', async () => {
    authService.logout.mockResolvedValue(undefined);
    const dto = { refreshToken: 'refresh-token' };
    await expect(controller.logout(dto)).resolves.toBeUndefined();
    expect(authService.logout).toHaveBeenCalledWith('refresh-token');
  });

  it('me delegates to AuthService.getProfile(user.id)', async () => {
    const profile: PublicUser = {
      id: 'user-id',
      email: 'user@example.com',
      role: UserRole.CUSTOMER,
      createdAt: new Date('2026-01-01T00:00:00.000Z'),
    };
    authService.getProfile.mockResolvedValue(profile);
    const user = {
      id: 'user-id',
      email: 'user@example.com',
      role: UserRole.CUSTOMER,
    };
    await expect(controller.me(user)).resolves.toBe(profile);
    expect(authService.getProfile).toHaveBeenCalledWith('user-id');
  });

  it('maps routes, methods and HTTP status codes', () => {
    const methods = AuthController.prototype as unknown as Record<
      string,
      object
    >;
    const meta = (key: string, target: object): unknown =>
      Reflect.getMetadata(key, target) as unknown;
    expect(meta(PATH_METADATA, AuthController)).toBe('auth');
    expect(meta(PATH_METADATA, methods.register)).toBe('register');
    expect(meta(METHOD_METADATA, methods.register)).toBe(RequestMethod.POST);
    expect(meta(HTTP_CODE_METADATA, methods.login)).toBe(200);
    expect(meta(HTTP_CODE_METADATA, methods.refresh)).toBe(200);
    expect(meta(HTTP_CODE_METADATA, methods.logout)).toBe(204);
    expect(meta(METHOD_METADATA, methods.login)).toBe(RequestMethod.POST);
    expect(meta(METHOD_METADATA, methods.refresh)).toBe(RequestMethod.POST);
    expect(meta(METHOD_METADATA, methods.logout)).toBe(RequestMethod.POST);
    expect(meta(PATH_METADATA, methods.me)).toBe('me');
    expect(meta(METHOD_METADATA, methods.me)).toBe(RequestMethod.GET);
  });
});
