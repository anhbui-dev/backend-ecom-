import { Injectable, Module, RequestMethod } from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { Test, TestingModule } from '@nestjs/testing';
import { getRepositoryToken } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import type { Repository } from 'typeorm';
import { AppModule } from './app.module';
import { AuthController } from './auth/auth.controller';
import { AuthModule } from './auth/auth.module';
import { AuthService } from './auth/auth.service';
import { User } from './auth/entities/user.entity';
import { JwtAuthGuard } from './auth/guards/jwt-auth.guard';
import { RolesGuard } from './auth/guards/roles.guard';
import { buildDataSourceOptions } from './database/data-source-options';

@Injectable()
class ExportedGuardsConsumer {
  constructor(
    readonly jwtAuthGuard: JwtAuthGuard,
    readonly rolesGuard: RolesGuard,
  ) {}
}

@Module({
  imports: [AuthModule],
  providers: [ExportedGuardsConsumer],
})
class ExportedGuardsConsumerModule {}

describe('AppModule', () => {
  let moduleRef: TestingModule;

  beforeAll(async () => {
    moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();
    await moduleRef.init();
  });

  afterAll(async () => {
    await moduleRef.close();
  });

  it('compiles AppModule and resolves the auth module, service, controller and DataSource', async () => {
    expect(moduleRef.get(AuthModule)).toBeDefined();
    expect(moduleRef.get(AuthService)).toBeDefined();
    expect(moduleRef.get(AuthController)).toBeDefined();
    const dataSource = moduleRef.get(DataSource);
    expect(dataSource).toBeDefined();
    await dataSource.runMigrations();
    const users = moduleRef.get<Repository<User>>(getRepositoryToken(User));
    expect(await users.count()).toBe(0);
  });

  it('exports JwtAuthGuard and RolesGuard from AuthModule', async () => {
    const exportedModule = await Test.createTestingModule({
      imports: [AppModule, ExportedGuardsConsumerModule],
    }).compile();
    try {
      await exportedModule.init();
      const consumer = exportedModule.get(ExportedGuardsConsumer);
      expect(consumer.jwtAuthGuard).toBeInstanceOf(JwtAuthGuard);
      expect(consumer.rolesGuard).toBeInstanceOf(RolesGuard);
      expect(exportedModule.get(JwtAuthGuard)).toBeInstanceOf(JwtAuthGuard);
      expect(exportedModule.get(RolesGuard)).toBeInstanceOf(RolesGuard);
    } finally {
      await exportedModule.close();
    }
  });

  it('never enables synchronize', () => {
    const options = buildDataSourceOptions({ databasePath: ':memory:' });
    expect(options.synchronize).toBe(false);
    expect(options.migrationsRun).toBe(false);
  });

  it('registers the auth routes', () => {
    const methods = AuthController.prototype as unknown as Record<
      string,
      object
    >;
    const meta = (key: string, target: object): unknown =>
      Reflect.getMetadata(key, target) as unknown;
    expect(meta(PATH_METADATA, AuthController)).toBe('auth');
    const expectedRoutes: Array<[string, string, RequestMethod]> = [
      ['register', 'register', RequestMethod.POST],
      ['login', 'login', RequestMethod.POST],
      ['refresh', 'refresh', RequestMethod.POST],
      ['logout', 'logout', RequestMethod.POST],
      ['me', 'me', RequestMethod.GET],
    ];
    for (const [method, path, verb] of expectedRoutes) {
      expect(meta(PATH_METADATA, methods[method])).toBe(path);
      expect(meta(METHOD_METADATA, methods[method])).toBe(verb);
    }
  });
});
