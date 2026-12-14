import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import type { Finding } from "../types";
import { activeFinding } from "./findings";
import { evaluateActiveGate } from "./gate";
import { ScopedHttp } from "./http";
import { ActiveStopError, BudgetExceededError, RedirectBlockedError, ScopeViolationError, budgetForRun } from "./budget";
import type { ActiveGateResult, ActiveRunContext } from "./types";

/**
 * Credential assessment against SYNTHETIC lab accounts only.
 *
 * Three bounded scenarios:
 *   - default credentials: the operator's explicit default pairs (env-sourced);
 *   - password spray: one password across the declared accounts;
 *   - brute force: a short password list per account.
 *
 * Rules, all enforced here:
 *   - policy.activeTesting.allowCredentialAttempts must be true;
 *   - liveCredentialAttempts must be false (this build never makes live attempts);
 *   - the active gate has already required labOnly + loopback + allowlist;
 *   - hard attempt caps, per-account caps, a delay between attempts, and the
 *     shared request budget;
 *   - lockout-aware: a 423/429 or the fixture's lockout marker stops every
 *     further attempt for that account;
 *   - evidence records account ids, counts and outcomes only. Usernames,
 *     passwords, cookies and response bodies are never stored.
 */

type ActiveAsset = Extract<Asset, { kind: "surface" }>;
type CredCfg = NonNullable<NonNullable<ActiveAsset["active"]>["credentials"]>;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const CHECK = "cred";

interface Account {
  id: string;
  username: string;
}

interface AttemptOutcome {
  attempted: boolean;
  success: boolean;
  lockout: boolean;
  status: number;
}

function parseStringArray(raw: string | undefined): string[] {
  if (!raw) return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0).slice(0, 50) : [];
  } catch {
    return [];
  }
}

function parseDefaultPairs(raw: string | undefined): { username: string; password: string }[] {
  if (!raw) return [];
  try {
    const v = JSON.parse(raw);
    if (!Array.isArray(v)) return [];
    return v
      .filter((x): x is { username: string; password: string } => !!x && typeof x === "object" && typeof x.username === "string" && typeof x.password === "string")
      .slice(0, 10);
  } catch {
    return [];
  }
}

export async function credentialFindings(
  asset: Asset,
  scope: LoadedScope,
  ctx: AssessCtx,
  run: ActiveRunContext,
): Promise<Finding[]> {
  if (asset.kind !== "surface") return [];
  const cfg = asset.active?.credentials;
  if (!cfg) return [];

  const gates = {
    default: evaluateActiveGate(asset, scope, "cred.default_credentials", run.grant),
    spray: evaluateActiveGate(asset, scope, "cred.password_spray", run.grant),
    brute: evaluateActiveGate(asset, scope, "cred.brute_force", run.grant),
    lockout: evaluateActiveGate(asset, scope, "cred.lockout_observed", run.grant),
  } as const;
  const first = gates.default.allowed ? gates.default : gates.spray.allowed ? gates.spray : gates.brute.allowed ? gates.brute : gates.lockout;
  if (!first.allowed) {
    ctx.note(`active credential checks skipped: ${first.reason}`);
    return [];
  }

  const accounts: Account[] = [];
  for (const a of cfg.accounts) {
    const username = ctx.env[a.usernameEnv];
    if (!username?.trim()) {
      ctx.note(`active credential checks skipped: ${a.usernameEnv} is not set (${a.id})`);
      return [];
    }
    accounts.push({ id: a.id, username: username.trim() });
  }
  const passwords = parseStringArray(ctx.env[cfg.passwordListEnv]);
  const defaults = parseDefaultPairs(ctx.env[cfg.defaultPairsEnv]);
  if (!passwords.length && !defaults.length) {
    ctx.note("active credential checks skipped: no synthetic password list or default pairs are configured");
    return [];
  }

  const budget = budgetForRun(first.gate.budget, run);
  const clients = new Map<string, ScopedHttp>();
  const clientFor = (gate: Extract<ActiveGateResult, { allowed: true }>): ScopedHttp => {
    const key = gate.gate.checkId;
    const existing = clients.get(key);
    if (existing) return existing;
    const client = new ScopedHttp({ asset, scope, ctx, gate: gate.gate, budget, run });
    clients.set(key, client);
    return client;
  };

  const attempted = new Map<string, number>();
  const locked = new Set<string>();
  const succeeded = new Set<string>();
  let scenarioAttempts = 0;
  const cap = cfg.maxAttempts;
  const findings: Finding[] = [];

  const attempt = async (
    client: ScopedHttp,
    account: Account,
    password: string,
    scenario: "default" | "spray" | "brute",
  ): Promise<AttemptOutcome> => {
    if (locked.has(account.id) || succeeded.has(account.id)) return { attempted: false, success: false, lockout: locked.has(account.id), status: 0 };
    if (scenarioAttempts >= Math.min(cap, cfg.maxAttempts)) return { attempted: false, success: false, lockout: false, status: 0 };
    const perAccount = attempted.get(account.id) ?? 0;
    const maxPerAccount = scenario === "brute" ? cfg.maxAttemptsPerAccount : 1;
    if (perAccount >= maxPerAccount) return { attempted: false, success: false, lockout: false, status: 0 };

    budget.beforeAttempt();
    scenarioAttempts++;
    attempted.set(account.id, perAccount + 1);
    const res = await client.request(cfg.path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ [cfg.usernameField]: account.username, [cfg.passwordField]: password }),
    });
    const success = res.status === 200 && res.body.includes(cfg.successMarker);
    const lockout = res.status === 423 || res.status === 429 || res.body.includes(cfg.lockoutMarker);
    if (success) succeeded.add(account.id);
    if (lockout) locked.add(account.id);
    run.audit("active_attempt", {
      runId: run.runId,
      checkId:
        scenario === "default" ? "cred.default_credentials" : scenario === "spray" ? "cred.password_spray" : "cred.brute_force",
      scenario,
      account: account.id,
      status: res.status,
      success,
      lockout,
      attemptsForAccount: attempted.get(account.id),
      // no username, password, body or cookie is written
    });
    if (cfg.delayMs > 0) await sleep(cfg.delayMs);
    return { attempted: true, success, lockout, status: res.status };
  };

  try {
    // 1) Explicit default credentials.
    if (gates.default.allowed) {
      const client = clientFor(gates.default);
      for (const pair of defaults) {
        if (scenarioAttempts >= Math.min(cap, cfg.maxAttempts)) break;
        const account = accounts.find((a) => a.username === pair.username);
        if (!account) continue;
        const out = await attempt(client, account, pair.password, "default");
        if (out.success) {
          findings.push(
            activeFinding({
              gate: gates.default.gate,
              ctx: run,
              checkId: "cred.default_credentials",
              target: `${client.baseUrl}${cfg.path}`,
              title: `Default credentials accepted for synthetic account ${account.id}`,
              description:
                "A vendor/default credential pair from the operator's synthetic lab list was accepted by the fixture. The credential value is not stored; only the account id and outcome are recorded.",
              evidence: [
                `scenario: default credentials against account ${account.id}`,
                `outcome: success (HTTP ${out.status}); fixture success marker matched`,
                `attempts used: ${attempted.get(account.id)}; total attempts in this module: ${scenarioAttempts}`,
                "username, password and response body are not stored",
              ],
              impact: "Default credentials give immediate access, often with administrative rights, and are routinely tried by attackers.",
              remediation: "Force a unique password at first use, remove vendor defaults, disable default accounts, and add MFA.",
              confidence: "high",
              metrics: { attempts: scenarioAttempts },
            }),
          );
          break;
        }
      }
    }

    // 2) Password spray: one password across the declared accounts.
    if (gates.spray.allowed && passwords.length) {
      const client = clientFor(gates.spray);
      const password = passwords[0]!;
      let hit: Account | undefined;
      for (const account of accounts) {
        if (scenarioAttempts >= Math.min(cap, cfg.maxAttempts)) break;
        const out = await attempt(client, account, password, "spray");
        if (out.success) {
          hit = account;
          break;
        }
        if (out.lockout) continue; // lockout-aware: stop this account, carry on with the others
      }
      if (hit) {
        findings.push(
          activeFinding({
            gate: gates.spray.gate,
            ctx: run,
            checkId: "cred.password_spray",
            target: `${client.baseUrl}${cfg.path}`,
            title: `Password spray succeeded for synthetic account ${hit.id}`,
            description:
              "One password from the synthetic list was tried across the declared lab accounts, and one accepted it. No credential value or body is stored; the evidence is the account id and outcome.",
            evidence: [
              `scenario: password spray across ${accounts.length} synthetic account(s)`,
              `outcome: success for account ${hit.id} (HTTP 200, fixture marker matched)`,
              `attempts used: ${scenarioAttempts}; lockouts observed: ${locked.size}`,
              "username, password and response body are not stored",
            ],
            impact: "A single commonly used password can unlock many accounts at once, which is why spray is so effective against reused passwords.",
            remediation: "Block common passwords, enforce MFA, rate-limit and lock out by risk, and monitor distributed failures across accounts.",
            confidence: "high",
            metrics: { attempts: scenarioAttempts, accounts: accounts.length },
          }),
        );
      }
    }

    // 3) Bounded brute force per account.
    if (gates.brute.allowed && passwords.length) {
      const client = clientFor(gates.brute);
      for (const account of accounts) {
        if (scenarioAttempts >= Math.min(cap, cfg.maxAttempts)) break;
        if (locked.has(account.id) || succeeded.has(account.id)) continue;
        for (const password of passwords) {
          if (scenarioAttempts >= Math.min(cap, cfg.maxAttempts)) break;
          const out = await attempt(client, account, password, "brute");
          if (out.success) {
            findings.push(
              activeFinding({
                gate: gates.brute.gate,
                ctx: run,
                checkId: "cred.brute_force",
                target: `${client.baseUrl}${cfg.path}`,
                title: `Bounded brute force succeeded for synthetic account ${account.id}`,
                description:
                  "A short, capped password list was tried against one synthetic account and a password was accepted before the account locked. The list is synthetic and the credential value is not stored.",
                evidence: [
                  `scenario: brute force against account ${account.id}`,
                  `outcome: success (HTTP ${out.status}, fixture marker matched) after ${attempted.get(account.id)} attempt(s)`,
                  `total attempts in this module: ${scenarioAttempts}; lockouts observed: ${locked.size}`,
                  "username, password and response body are not stored",
                ],
                impact: "Weak passwords can be guessed within a small number of attempts when lockout, throttling or MFA is absent.",
                remediation: "Enforce a strong password policy or passkeys, lock out or throttle after repeated failures, alert on distributed attempts, and require MFA.",
                confidence: "high",
                metrics: { attempts: scenarioAttempts },
              }),
            );
            break;
          }
          if (out.lockout) break; // stop this account immediately
        }
      }
    }

    // Positive control: lockout was observed and respected.
    if (gates.lockout.allowed && locked.size) {
      const gate = gates.lockout;
      findings.push(
        activeFinding({
          gate: gate.gate,
          ctx: run,
          checkId: "cred.lockout_observed",
          target: `${clientFor(gate).baseUrl}${cfg.path}`,
          title: `Account lockout stopped further credential attempts (${locked.size} account(s))`,
          description:
            "The fixture returned its lockout signal after repeated failures. The credential module stopped every further attempt for those accounts. This is a positive control for lockout-aware stopping, not a weakness.",
          evidence: [
            `lockout observed for ${locked.size} synthetic account(s)`,
            `attempts used: ${scenarioAttempts} (hard cap ${cfg.maxAttempts})`,
            "no further attempt was made for a locked account",
          ],
          impact: "Lockout limits online guessing, but can itself be abused for denial of service; pair it with risk-based throttling and alerting.",
          remediation: "Keep lockout/throttling, alert on repeated failures, and ensure legitimate users have a safe recovery path.",
          confidence: "high",
          severity: "info",
          metrics: { lockouts: locked.size, attempts: scenarioAttempts },
        }),
      );
    }
  } catch (e) {
    if (e instanceof ActiveStopError || e instanceof BudgetExceededError) {
      ctx.note(`active credential checks stopped: ${e.message}`);
    } else if (e instanceof RedirectBlockedError || e instanceof ScopeViolationError) {
      ctx.note(`active credential check refused: ${e.message}`);
    } else {
      ctx.note(`active credential check failed: ${(e as Error).message}`);
    }
  }
  return findings;
}
