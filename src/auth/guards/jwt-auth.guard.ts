import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import type { AccessTokenPayload, RequestWithUser } from '../auth.types';
import { UserRole } from '../entities/user.entity';

const INVALID_ACCESS_TOKEN = 'Invalid or expired access token';

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly jwtService: JwtService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<RequestWithUser>();
    const header = request.headers.authorization;
    if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
      throw new UnauthorizedException(INVALID_ACCESS_TOKEN);
    }
    const token = header.slice(7).trim();
    if (!token) {
      throw new UnauthorizedException(INVALID_ACCESS_TOKEN);
    }
    try {
      const payload =
        await this.jwtService.verifyAsync<AccessTokenPayload>(token);
      if (
        !payload ||
        payload.type !== 'access' ||
        typeof payload.sub !== 'string' ||
        payload.sub.length === 0 ||
        typeof payload.email !== 'string' ||
        !Object.values(UserRole).includes(payload.role)
      ) {
        throw new UnauthorizedException(INVALID_ACCESS_TOKEN);
      }
      request.user = {
        id: payload.sub,
        email: payload.email,
        role: payload.role,
      };
      return true;
    } catch {
      throw new UnauthorizedException(INVALID_ACCESS_TOKEN);
    }
  }
}
