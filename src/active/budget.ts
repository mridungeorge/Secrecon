import { existsSync } from "node:fs";
import type { ActiveRunContext, ActiveBudgetLimits } from "./types";

/**
 * Emergency stop, hard caps and rate limiting for active runs.
 *
 * Every outbound active request passes through RunBudget. The stop can be
 * triggered in-process (operator clicks stop, an assessor throws) or
 * out-of-band by setting SECRECON_EMERGENCY_STOP or creating the stop file.
 * Once stopped, no further request or credential attempt can be made.
 */

export class ActiveStopError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ActiveStopError";
  }
}

export class BudgetExceededError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BudgetExceededError";
  }
}

export class ScopeViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScopeViolationError";
  }
}

export class RedirectBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RedirectBlockedError";
  }
}

export class GateDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GateDeniedError";
  }
}

export interface EmergencyStopOptions {
  runId: string;
  /** Check process.env.SECRECON_EMERGENCY_STOP. Default true. */
  checkEnv?: boolean;
  /** Also stop if this file exists. Default: SECRECON_EMERGENCY_STOP_FILE or /tmp/secrecon-emergency-stop. */
  filePath?: string;
  checkFile?: boolean;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export class EmergencyStop {
  private stopped = false;
  private reason = "";
  private readonly controller = new AbortController();
  private readonly checkEnv: boolean;
  private readonly checkFile: boolean;
  private readonly filePath: string;

  constructor(private readonly opts: EmergencyStopOptions) {
    this.checkEnv = opts.checkEnv ?? true;
    this.checkFile = opts.checkFile ?? true;
    this.filePath = opts.filePath ?? process.env.SECRECON_EMERGENCY_STOP_FILE ?? "/tmp/secrecon-emergency-stop";
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  get isStopped(): boolean {
    this.checkExternal();
    return this.stopped;
  }

  get stopReason(): string {
    return this.reason;
  }

  stop(reason: string): void {
    if (this.stopped) return;
    this.stopped = true;
    this.reason = reason || "stopped by operator";
    this.controller.abort(new ActiveStopError(this.reason));
  }

  assertRunning(): void {
    this.checkExternal();
    if (this.stopped) throw new ActiveStopError(`active run stopped: ${this.reason}`);
  }

  private checkExternal(): void {
    if (this.stopped) return;
    if (this.checkEnv && process.env.SECRECON_EMERGENCY_STOP) {
      this.stop("SECRECON_EMERGENCY_STOP is set");
      return;
    }
    if (this.checkFile && existsSync(this.filePath)) this.stop(`emergency stop file present: ${this.filePath}`);
  }
}

export interface BudgetSnapshot {
  runId: string;
  requests: number;
  attempts: number;
  startedAt: string;
  elapsedMs: number;
  stopped: boolean;
  stopReason: string;
}

/**
 * Counts and paces active traffic. Both request and attempt counters are hard
 * caps: once exceeded, the run throws and the caller must stop, not retry.
 */
export class RunBudget {
  private requests = 0;
  private attempts = 0;
  private readonly started = Date.now();
  private nextAllowedAt = 0;

  constructor(
    private readonly limits: ActiveBudgetLimits,
    private readonly stop: EmergencyStop,
    private readonly runId: string,
  ) {}

  get requestCount(): number {
    return this.requests;
  }

  get attemptCount(): number {
    return this.attempts;
  }

  async beforeRequest(): Promise<void> {
    this.stop.assertRunning();
    if (Date.now() - this.started > this.limits.maxDurationMs) {
      throw new BudgetExceededError(`active run exceeded its time budget (${this.limits.maxDurationMs} ms)`);
    }
    if (this.requests >= this.limits.maxRequests) {
      throw new BudgetExceededError(`active run reached its request cap (${this.limits.maxRequests})`);
    }
    // Reserve synchronously, before yielding, so concurrent modules cannot
    // each observe the same available slot and exceed the shared cap.
    const now = Date.now();
    const scheduledAt = Math.max(now, this.nextAllowedAt);
    this.nextAllowedAt = scheduledAt + Math.ceil(1000 / this.limits.requestsPerSecond);
    this.requests++;
    if (scheduledAt > now) await sleep(scheduledAt - now);
    this.stop.assertRunning();
    if (Date.now() - this.started > this.limits.maxDurationMs) {
      throw new BudgetExceededError(`active run exceeded its time budget (${this.limits.maxDurationMs} ms)`);
    }
  }

  beforeAttempt(): void {
    this.stop.assertRunning();
    if (this.attempts >= this.limits.maxAttempts) {
      throw new BudgetExceededError(`active run reached its attempt cap (${this.limits.maxAttempts})`);
    }
    this.attempts++;
  }

  snapshot(): BudgetSnapshot {
    return {
      runId: this.runId,
      requests: this.requests,
      attempts: this.attempts,
      startedAt: new Date(this.started).toISOString(),
      elapsedMs: Date.now() - this.started,
      stopped: this.stop.isStopped,
      stopReason: this.stop.stopReason,
    };
  }
}

/** Abort on either timeout or an emergency stop. */
export function signalFor(stop: EmergencyStop, timeoutMs: number): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  // AbortSignal.any exists on the Node versions this project targets.
  if (typeof AbortSignal.any === "function") return AbortSignal.any([stop.signal, timeout]);
  return timeout;
}

/** One budget for the entire run, shared across modules and assets. */
const runBudgets = new WeakMap<ActiveRunContext, RunBudget>();
export function budgetForRun(limits: ActiveBudgetLimits, run: ActiveRunContext): RunBudget {
  let budget = runBudgets.get(run);
  if (!budget) {
    budget = new RunBudget(limits, run.stop, run.runId);
    runBudgets.set(run, budget);
  }
  return budget;
}
