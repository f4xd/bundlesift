/** Time and chance, behind an interface so that tests can run without waiting. */
export interface Clock {
  now(): number;
  sleep(milliseconds: number): Promise<void>;
  /** A number in [0, 1). */
  random(): number;
}

/** The longest wait a timer of the platform takes. Asked for more, it fires at once. */
export const LONGEST_TIMER_MS = 2 ** 31 - 1;

/**
 * Waits in steps that a timer can take. A very low rate in a scope file asks
 * for a very long wait, and one timer would cut that to no wait at all.
 */
export async function sleepInSteps(milliseconds: number, timer: (step: number) => Promise<void>): Promise<void> {
  let left = milliseconds;
  while (left > 0) {
    const step = Math.min(left, LONGEST_TIMER_MS);
    await timer(step);
    left -= step;
  }
}

export const systemClock: Clock = {
  now: () => Date.now(),
  sleep: (milliseconds) => sleepInSteps(milliseconds, (step) => new Promise((resolve) => setTimeout(resolve, step))),
  random: () => Math.random(),
};

const MAX_SLOWDOWN = 8;

/**
 * Spaces out requests per host. Each host gets one request per interval, plus
 * up to a quarter of an interval of jitter, so the rate never goes above what
 * the scope file allows.
 */
export class HostLimiter {
  private readonly clock: Clock;
  private readonly nextSlot = new Map<string, number>();
  private readonly slowdown = new Map<string, number>();

  constructor(clock: Clock) {
    this.clock = clock;
  }

  async wait(host: string, requestsPerSecond: number): Promise<void> {
    const interval = (1000 / requestsPerSecond) * (this.slowdown.get(host) ?? 1);
    const now = this.clock.now();
    const slot = Math.max(now, this.nextSlot.get(host) ?? 0);
    this.nextSlot.set(host, slot + interval + this.clock.random() * interval * 0.25);
    if (slot > now) await this.clock.sleep(slot - now);
  }

  /** Halves the rate for a host that asked the tool to slow down. */
  slowDown(host: string): void {
    this.slowdown.set(host, Math.min(MAX_SLOWDOWN, (this.slowdown.get(host) ?? 1) * 2));
  }

  /** Keeps a host untouched for a while, when it said how long to wait. */
  pause(host: string, milliseconds: number): void {
    const until = this.clock.now() + milliseconds;
    if ((this.nextSlot.get(host) ?? 0) < until) this.nextSlot.set(host, until);
  }
}

/** Limits how many requests are in flight at once. */
export class Semaphore {
  private readonly limit: number;
  private active = 0;
  private readonly waiting: Array<() => void> = [];

  constructor(limit: number) {
    this.limit = Math.max(1, Math.floor(limit));
  }

  async acquire(): Promise<() => void> {
    if (this.active < this.limit) {
      this.active++;
    } else {
      // The slot is handed over directly by whoever releases it.
      await new Promise<void>((resolve) => this.waiting.push(resolve));
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.waiting.shift();
      if (next !== undefined) next();
      else this.active--;
    };
  }
}
