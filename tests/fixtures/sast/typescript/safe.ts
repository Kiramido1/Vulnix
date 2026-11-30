import { Request, Response } from 'express';
import { createHash, randomBytes } from 'crypto';

interface User {
  id: number;
  name: string;
  password?: string;
  token: string | null;
}

type Handler<T = unknown> = (req: Request, res: Response) => Promise<T>;

enum Role { Admin = 'admin', User = 'user' }

export class UserService<T extends User> {
  private readonly cache: Map<string, T> = new Map<string, T>();

  constructor(private readonly db: Database, private secret: string) {}

  async find(id: number): Promise<T | undefined> {
    const rows = await this.db.query<T>('SELECT * FROM users WHERE id = $1', [id]);
    return rows[0] as T;
  }

  hash(value: string): string {
    return createHash('sha256').update(value).digest('hex');
  }

  newToken(): string {
    return randomBytes(32).toString('hex');
  }
}

export const handler: Handler<void> = async (req: Request, res: Response): Promise<void> => {
  const id: number = parseInt(req.params.id, 10);
  const label: string = `user-${id}`;
  const ratio = a / b / c;
  const ok = x < y && y > z;
  res.json({ id, label, ratio, ok });
};

function assertNever(value: never): never {
  throw new Error(`Unexpected value: ${value}`);
}

export function isAdmin(user?: User | null): user is User {
  return user?.name === Role.Admin;
}
