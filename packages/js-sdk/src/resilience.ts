export class RetryError extends Error {
  readonly attempts: number;
  constructor(attempts: number, message: string) {
    super(`Operation failed after ${attempts} attempt(s): ${message}`);
    this.name = "RetryError";
    this.attempts = attempts;
  }
}

export class PaginationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PaginationError";
  }
}

export async function retryAsync<T>(
  fn: () => Promise<T>,
  opts: {
    maxAttempts?: number;
    baseDelayMs?: number;
    maxDelayMs?: number;
    jitterRatio?: number;
    sleepFn?: (ms: number) => Promise<void>;
  } = {},
): Promise<T> {
  const maxAttempts = Math.max(1, opts.maxAttempts ?? 3);
  const baseDelayMs = opts.baseDelayMs ?? 200;
  const maxDelayMs = opts.maxDelayMs ?? 10_000;
  const jitterRatio = opts.jitterRatio ?? 0.2;
  const sleep = opts.sleepFn ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (attempt === maxAttempts) break;
      const exp = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      const jitter = exp * jitterRatio * Math.random();
      await sleep(exp + jitter);
    }
  }
  const msg = lastError instanceof Error ? lastError.message : String(lastError);
  throw new RetryError(maxAttempts, msg);
}

export class AsyncRateLimiter {
  private tokens: number;
  private lastRefillMs: number;
  private readonly ratePerSecond: number;
  private readonly burst: number;

  constructor(ratePerSecond: number, burst = 1) {
    this.ratePerSecond = Math.max(0.01, ratePerSecond);
    this.burst = Math.max(1, burst);
    this.tokens = this.burst;
    this.lastRefillMs = Date.now();
  }

  async acquire(): Promise<void> {
    while (true) {
      const now = Date.now();
      const elapsedSec = (now - this.lastRefillMs) / 1000;
      this.tokens = Math.min(this.burst, this.tokens + elapsedSec * this.ratePerSecond);
      this.lastRefillMs = now;
      if (this.tokens >= 1) {
        this.tokens -= 1;
        return;
      }
      const waitMs = Math.ceil(((1 - this.tokens) / this.ratePerSecond) * 1000);
      await new Promise((r) => setTimeout(r, Math.max(1, waitMs)));
    }
  }
}

export async function paginateCursor<T>(
  fetchPage: (cursor: string | null) => Promise<[T[], string | null]>,
  opts: { maxPages?: number; rateLimiter?: AsyncRateLimiter } = {},
): Promise<T[]> {
  const maxPages = Math.max(1, opts.maxPages ?? 100);
  const items: T[] = [];
  const seen = new Set<string>();
  let cursor: string | null = null;

  for (let i = 0; i < maxPages; i += 1) {
    if (opts.rateLimiter) {
      await opts.rateLimiter.acquire();
    }
    const [pageItems, nextCursor] = await fetchPage(cursor);
    items.push(...pageItems);
    if (!nextCursor) {
      return items;
    }
    if (seen.has(nextCursor)) {
      throw new PaginationError(`Pagination loop detected on cursor '${nextCursor}'`);
    }
    seen.add(nextCursor);
    cursor = nextCursor;
  }

  throw new PaginationError(`Pagination exceeded maxPages=${maxPages}`);
}
