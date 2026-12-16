import { after } from 'next/server';

export function runAfterResponse(fn: () => Promise<void>): void {
  try {
    after(fn);
  } catch {
    // Outside Next.js request ALS (e.g., direct Vitest handler invocation)
    void fn().catch(() => {});
  }
}
