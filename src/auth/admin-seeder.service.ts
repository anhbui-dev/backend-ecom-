import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import { normalizeEmail } from './email.util';
import { User, UserRole } from './entities/user.entity';
import { hashPassword } from './password.util';

@Injectable()
export class AdminSeederService implements OnApplicationBootstrap {
  private readonly logger = new Logger(AdminSeederService.name);

  constructor(
    @InjectRepository(User) private readonly users: Repository<User>,
    private readonly config: ConfigService,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    const email = (this.config.get<string>('ADMIN_EMAIL') ?? '').trim();
    const password = this.config.get<string>('ADMIN_PASSWORD') ?? '';
    if (!email || !password) {
      return;
    }
    const normalizedEmail = normalizeEmail(email);
    let existing = await this.users.findOne({
      where: { email: normalizedEmail },
    });
    if (!existing) {
      const passwordHash = await hashPassword(password);
      try {
        await this.users.save(
          this.users.create({
            email: normalizedEmail,
            passwordHash,
            role: UserRole.ADMIN,
          }),
        );
        this.logger.log(`Admin user created from env: ${normalizedEmail}`);
        return;
      } catch (err) {
        if (
          err instanceof QueryFailedError &&
          /UNIQUE constraint failed: users\.email/.test(err.message)
        ) {
          existing = await this.users.findOne({
            where: { email: normalizedEmail },
          });
          if (!existing) {
            throw err;
          }
        } else {
          throw err;
        }
      }
    }
    if (existing.role !== UserRole.ADMIN) {
      await this.users.update({ id: existing.id }, { role: UserRole.ADMIN });
      this.logger.log(
        `Existing user promoted to admin from env: ${normalizedEmail}`,
      );
    }
  }
}
