import {
  Controller,
  ExecutionContext,
  ForbiddenException,
  Get,
  INestApplication,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import type { NextFunction, Response } from 'express';
import request from 'supertest';
import { App } from 'supertest/types';
import type { AuthenticatedUser, RequestWithUser } from '../auth.types';
import { ROLES_KEY, Roles } from '../decorators/roles.decorator';
import { UserRole } from '../entities/user.entity';
import { RolesGuard } from './roles.guard';

const noRolesHandler = () => undefined;
const emptyRolesHandler = () => undefined;
Reflect.defineMetadata(ROLES_KEY, [], emptyRolesHandler);
const adminHandler = () => undefined;
Reflect.defineMetadata(ROLES_KEY, [UserRole.ADMIN], adminHandler);
const multiRoleHandler = () => undefined;
Reflect.defineMetadata(
  ROLES_KEY,
  [UserRole.ADMIN, UserRole.CUSTOMER],
  multiRoleHandler,
);
class NoRolesController {}

class DecoratedRolesController {
  @Roles(UserRole.ADMIN, UserRole.CUSTOMER)
  handler(): void {
    // decorator metadata target
  }
}

function contextFor(
  handler: () => unknown,
  cls: new () => unknown,
  user?: AuthenticatedUser,
): ExecutionContext {
  const fakeRequest: Partial<RequestWithUser> = { user };
  return {
    getHandler: () => handler,
    getClass: () => cls,
    switchToHttp: () => ({ getRequest: () => fakeRequest }),
  } as unknown as ExecutionContext;
}

describe('RolesGuard', () => {
  const reflector = new Reflector();
  const guard = new RolesGuard(reflector);
  const adminUser: AuthenticatedUser = {
    id: 'u1',
    email: 'u1@example.com',
    role: UserRole.ADMIN,
  };
  const customerUser: AuthenticatedUser = {
    id: 'u2',
    email: 'u2@example.com',
    role: UserRole.CUSTOMER,
  };

  it('allows when no roles metadata is set even with no user', () => {
    expect(
      guard.canActivate(contextFor(noRolesHandler, NoRolesController)),
    ).toBe(true);
    expect(
      guard.canActivate(contextFor(emptyRolesHandler, NoRolesController)),
    ).toBe(true);
  });

  it('Roles stores all roles as metadata', () => {
    const descriptor = Object.getOwnPropertyDescriptor(
      DecoratedRolesController.prototype,
      'handler',
    );
    const meta = Reflect.getMetadata(
      ROLES_KEY,
      descriptor?.value as object,
    ) as unknown;
    expect(meta).toEqual([UserRole.ADMIN, UserRole.CUSTOMER]);
  });

  it('allows a user whose role is required', () => {
    expect(
      guard.canActivate(contextFor(adminHandler, NoRolesController, adminUser)),
    ).toBe(true);
  });

  it('allows any of multiple required roles', () => {
    expect(
      guard.canActivate(
        contextFor(multiRoleHandler, NoRolesController, customerUser),
      ),
    ).toBe(true);
  });

  it('forbids a user with a different role', () => {
    let caught: unknown;
    try {
      guard.canActivate(
        contextFor(adminHandler, NoRolesController, customerUser),
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ForbiddenException);
    expect((caught as ForbiddenException).message).toBe(
      'Insufficient permissions',
    );
    expect((caught as ForbiddenException).getStatus()).toBe(403);
  });

  it('throws Unauthorized when roles are required but no user is attached', () => {
    expect(() =>
      guard.canActivate(contextFor(adminHandler, NoRolesController)),
    ).toThrow(new UnauthorizedException('Invalid or expired access token'));
  });

  it('prefers handler metadata over class metadata', () => {
    class CustomerOnlyController {}
    Reflect.defineMetadata(
      ROLES_KEY,
      [UserRole.CUSTOMER],
      CustomerOnlyController,
    );
    expect(
      guard.canActivate(
        contextFor(adminHandler, CustomerOnlyController, adminUser),
      ),
    ).toBe(true);
    expect(() =>
      guard.canActivate(
        contextFor(adminHandler, CustomerOnlyController, customerUser),
      ),
    ).toThrow(ForbiddenException);
  });

  it('falls back to class metadata when the handler has none', () => {
    class AdminOnlyController {}
    Reflect.defineMetadata(ROLES_KEY, [UserRole.ADMIN], AdminOnlyController);
    expect(
      guard.canActivate(
        contextFor(noRolesHandler, AdminOnlyController, adminUser),
      ),
    ).toBe(true);
    expect(() =>
      guard.canActivate(
        contextFor(noRolesHandler, AdminOnlyController, customerUser),
      ),
    ).toThrow(ForbiddenException);
  });
});

@Controller('rbac-test')
@UseGuards(RolesGuard)
class RbacTestController {
  @Get('admin')
  @Roles(UserRole.ADMIN)
  adminOnly(): string {
    return 'admin';
  }

  @Get('open')
  open(): string {
    return 'open';
  }
}

describe('RolesGuard (Nest app)', () => {
  let app: INestApplication<App>;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [RbacTestController],
    }).compile();
    app = moduleRef.createNestApplication();
    app.use((req: RequestWithUser, _res: Response, next: NextFunction) => {
      const role = req.headers['x-test-role'];
      if (typeof role === 'string') {
        req.user = {
          id: 'u1',
          email: 'u1@example.com',
          role: role as UserRole,
        };
      }
      next();
    });
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  it('allows an admin on a @Roles(UserRole.ADMIN) route', async () => {
    const res = await request(app.getHttpServer())
      .get('/rbac-test/admin')
      .set('x-test-role', 'admin');
    expect(res.status).toBe(200);
    expect(res.text).toBe('admin');
  });

  it('returns 403 for a customer on a @Roles(UserRole.ADMIN) route', async () => {
    const res = await request(app.getHttpServer())
      .get('/rbac-test/admin')
      .set('x-test-role', 'customer');
    expect(res.status).toBe(403);
    const body = res.body as {
      statusCode: number;
      message: string;
      error: string;
    };
    expect(body).toEqual({
      statusCode: 403,
      message: 'Insufficient permissions',
      error: 'Forbidden',
    });
  });

  it('returns 401 when no user is attached on a @Roles route', async () => {
    const res = await request(app.getHttpServer()).get('/rbac-test/admin');
    expect(res.status).toBe(401);
    const body = res.body as {
      statusCode: number;
      message: string;
      error: string;
    };
    expect(body).toEqual({
      statusCode: 401,
      message: 'Invalid or expired access token',
      error: 'Unauthorized',
    });
  });

  it('allows a route without @Roles without a user', async () => {
    const res = await request(app.getHttpServer()).get('/rbac-test/open');
    expect(res.status).toBe(200);
    expect(res.text).toBe('open');
  });
});
