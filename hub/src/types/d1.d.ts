// Minimal D1 type declarations — avoids pulling in @cloudflare/workers-types
// which conflicts with DOM/@types/node in a Next.js tsconfig.

interface D1Result<T = unknown> {
  results?: T[];
  success: boolean;
  meta: { changes: number; duration: number; last_row_id?: number; changed_db?: boolean; size_after?: number; rows_read?: number; rows_written?: number };
}

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = unknown>(colName?: string): Promise<T | null>;
  all<T = unknown>(): Promise<D1Result<T>>;
  run<T = unknown>(): Promise<D1Result<T>>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch(statements: D1PreparedStatement[]): Promise<D1Result[]>;
  exec(query: string): Promise<{ count: number; duration: number }>;
}
