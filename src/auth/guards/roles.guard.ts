import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { RequestWithUser } from '../auth.types';
import { ROLES_KEY } from '../decorators/roles.decorator';
import type { UserRole } from '../entities/user.entity';

/**
 * Use after JwtAuthGuard: `@UseGuards(JwtAuthGuard, RolesGuard)` with
 * `@Roles(UserRole.ADMIN)` on the handler or controller.
 */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<UserRole[]>(ROLES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!required || required.length === 0) {
      return true;
    }
    const user = context.switchToHttp().getRequest<RequestWithUser>().user;
    if (!user) {
      throw new UnauthorizedException('Invalid or expired access token');
    }
    if (!required.includes(user.role)) {
      throw new ForbiddenException('Insufficient permissions');
    }
    return true;
  }
}
