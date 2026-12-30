#!/usr/bin/env node
// Stage 1 deterministic verifier (runs in untrusted PR job with ZERO secrets and ZERO id-token).
// Security invariants:
// 1. Reads verify.steps and customization.seams from --base-manifest so an untrusted PR cannot weaken its own gate.
// 2. Strips subprocess environment to a strict allowlist (excluding RUNNER_TEMP & all tokens/secrets).
// 3. Uses `git -c core.quotePath=false diff --raw -z` to inspect exact unquoted paths & modes (rejects symlinks/submodules).
// 4. Fails fast on Seam Guard violations before executing npm ci / verify.steps.
// 5. Validates modified HEAD levi.json against base manifest so PRs cannot sneak invalid or weakening manifest changes.

import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { parseManifest, parseManifestFile } from "./manifest.mjs";
import { evaluateSeamGuard } from "./seam-guard.mjs";
import { buildAgentPacket, extractFailureDiagnostics, redactText, renderPacketMarkdown } from "./packet.mjs";

const SAFE_ENV_KEYS = new Set([
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "TERM",
  "TZ",
  "CI",
  "NODE_ENV",
  "NEXT_TELEMETRY_DISABLED",
  "GITHUB_SHA",
  "GITHUB_REF",
  "GITHUB_REPOSITORY",
  "GITHUB_WORKSPACE",
  "RUNNER_OS",
]);

const SAFE_GIT_REF = /^[a-zA-Z0-9._/~^@-]{1,128}$/;

function isSafeGitRef(ref) {
  return typeof ref === "string" && SAFE_GIT_REF.test(ref) && !ref.startsWith("-") && !ref.includes("..");
}

function buildSanitizedEnv(sourceEnv = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(sourceEnv)) {
    if (v === undefined) continue;
    if (SAFE_ENV_KEYS.has(k) || /^(?:LC_|PLAYWRIGHT_|COREPACK_|LEVI_VERIFIER_BROWSER$)/.test(k)) {
      out[k] = v;
    }
  }
  return out;
}

function resolveBundledYarnRelease(cwd) {
  const releasesDir = resolve(cwd, ".yarn", "releases");
  if (!existsSync(releasesDir)) return null;
  try {
    const dirStat = lstatSync(releasesDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return null;
    const candidates = readdirSync(releasesDir)
      .filter((name) => /^yarn-[0-9][0-9A-Za-z._-]*\.cjs$/.test(name))
      .sort();
    if (candidates.length === 0) return null;
    const candidatePath = resolve(releasesDir, candidates[candidates.length - 1]);
    const st = lstatSync(candidatePath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    return candidatePath;
  } catch {
    return null;
  }
}

export function resolveScriptRunner(profile, cwd) {
  if (profile === "pnpm-scripts") {
    return { cmd: "pnpm", prefix: [], label: "pnpm", installArgs: ["install", "--frozen-lockfile", "--ignore-scripts"], extraEnv: {} };
  }
  if (profile === "yarn-scripts") {
    const bundled = resolveBundledYarnRelease(cwd);
    return {
      cmd: bundled ? process.execPath : "yarn",
      prefix: bundled ? [bundled] : [],
      label: "yarn",
      installArgs: ["install", "--immutable"],
      extraEnv: { YARN_ENABLE_SCRIPTS: "false", YARN_ENABLE_TELEMETRY: "0" },
    };
  }
  return { cmd: "npm", prefix: [], label: "npm", installArgs: ["ci", "--ignore-scripts"], extraEnv: {} };
}

function runCmd(cmd, args, cwd, timeoutMs = 300_000, extraEnv = {}) {
  const startedAt = Date.now();
  const res = spawnSync(cmd, args, {
    cwd,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
    env: { ...buildSanitizedEnv(process.env), ...extraEnv },
  });
  return {
    exitCode: res.status ?? (res.signal ? 124 : 1),
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    error: res.error ? res.error.message : null,
    durationMs: Date.now() - startedAt,
  };
}

// Parse `git -c core.quotePath=false diff --raw -z` output into `{ path, mode }[]`.
export function parseGitRawDiffZ(raw) {
  const tokens = String(raw ?? "").split("\0");
  const entries = [];
  let i = 0;
  while (i < tokens.length) {
    const header = tokens[i];
    i += 1;
    if (!header || !header.startsWith(":")) continue;
    // Format: :oldmode newmode oldsha newsha status[score]
    const parts = header.slice(1).trim().split(/\s+/);
    const newMode = parts[1] ?? "";
    const status = parts[4] ?? "";
    if (status.startsWith("R") || status.startsWith("C")) {
      const oldPath = tokens[i] ?? "";
      const newPath = tokens[i + 1] ?? "";
      i += 2;
      if (oldPath) entries.push({ path: oldPath, mode: parts[0] ?? "" });
      if (newPath) entries.push({ path: newPath, mode: newMode });
    } else {
      const filePath = tokens[i] ?? "";
      i += 1;
      if (filePath) entries.push({ path: filePath, mode: newMode });
    }
  }
  return entries;
}

function listChangedEntries(workdir, baseRef, headRef) {
  if (!isSafeGitRef(baseRef) || !isSafeGitRef(headRef)) {
    return { ok: false, entries: [], error: `Refused unsafe git ref ("${baseRef}" / "${headRef}").` };
  }
  const res = spawnSync(
    "git",
    ["-c", "core.quotePath=false", "diff", "--raw", "-z", `${baseRef}...${headRef}`, "--"],
    { cwd: workdir, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 },
  );
  if (res.status === 0) {
    return { ok: true, entries: parseGitRawDiffZ(res.stdout) };
  }
  const fallback = spawnSync(
    "git",
    ["-c", "core.quotePath=false", "diff", "--raw", "-z", baseRef, headRef, "--"],
    { cwd: workdir, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 },
  );
  if (fallback.status === 0) {
    return { ok: true, entries: parseGitRawDiffZ(fallback.stdout) };
  }
  return { ok: false, entries: [], error: (fallback.stderr || res.stderr || "git diff failed").trim() };
}

function readHeadSha(workdir) {
  const res = spawnSync("git", ["rev-parse", "HEAD"], { cwd: workdir, encoding: "utf8" });
  return res.status === 0 ? res.stdout.trim() : "0".repeat(40);
}

function detectSensitiveManifestChanges(baseManifest, headManifest) {
  const changed = [];
  if (baseManifest.mode !== headManifest.mode) changed.push("mode");
  if ((baseManifest.upstream?.repo ?? null) !== (headManifest.upstream?.repo ?? null)) changed.push("upstream.repo");
  if (JSON.stringify(baseManifest.verify) !== JSON.stringify(headManifest.verify)) changed.push("verify");
  if (JSON.stringify(baseManifest.customization.seams) !== JSON.stringify(headManifest.customization.seams)) {
    changed.push("customization.seams");
  }
  if (JSON.stringify(baseManifest.customization.core_patches) !== JSON.stringify(headManifest.customization.core_patches)) {
    changed.push("customization.core_patches");
  }
  if (JSON.stringify(baseManifest.factory) !== JSON.stringify(headManifest.factory)) changed.push("factory");
  return changed;
}

// Hardened OIDC reporter used ONLY by trusted workflows (Stage 2 / Maintenance) — NEVER by untrusted Stage 1 PR jobs.
// `allowLocalLoopback` is programmatic-only (never read from env vars) and permits ONLY 127.0.0.1/localhost for local simulations.
function isLoopbackHttp(parsed) {
  return (
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]")
  );
}

export async function reportPacketViaOidc({
  leviUrl,
  packet,
  markdown,
  stage = packet?.stage ?? "stage2",
  allowedOrigins = null,
  allowLocalLoopback = false,
  fetcher = fetch,
  env = process.env,
  timeoutMs = 15_000,
}) {
  if (!leviUrl) return { sent: false, reason: "no_levi_url" };
  let parsedLevi;
  try {
    parsedLevi = new URL(leviUrl);
  } catch {
    return { sent: false, reason: "invalid_levi_url" };
  }
  if (parsedLevi.protocol !== "https:" && !(allowLocalLoopback && isLoopbackHttp(parsedLevi))) {
    return { sent: false, reason: "insecure_levi_url" };
  }
  if (Array.isArray(allowedOrigins) && allowedOrigins.length > 0 && !allowedOrigins.includes(parsedLevi.origin)) {
    return { sent: false, reason: "disallowed_levi_origin" };
  }

  const reqUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const reqToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!reqUrl || !reqToken) return { sent: false, reason: "no_oidc_env" };

  let tokenUrl;
  try {
    tokenUrl = new URL(reqUrl);
  } catch {
    return { sent: false, reason: "invalid_oidc_url" };
  }
  if (tokenUrl.protocol !== "https:" && !(allowLocalLoopback && isLoopbackHttp(tokenUrl))) {
    return { sent: false, reason: "insecure_oidc_url" };
  }
  tokenUrl.searchParams.set("audience", parsedLevi.origin);

  const oidcRes = await fetcher(tokenUrl.toString(), {
    headers: { Authorization: `Bearer ${reqToken}`, Accept: "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!oidcRes.ok) {
    return { sent: false, reason: `oidc_fetch_${oidcRes.status}` };
  }
  const { value: idToken } = await oidcRes.json();
  if (!idToken) return { sent: false, reason: "oidc_empty" };

  const reportUrl = new URL("/api/factory/oidc/report", parsedLevi.origin);
  const postRes = await fetcher(reportUrl.toString(), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${idToken}`,
    },
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
    body: JSON.stringify({ stage, packet, markdown }),
  });
  return { sent: postRes.ok, status: postRes.status, ...(postRes.ok ? {} : { reason: `report_http_${postRes.status}` }) };
}

export async function runStage1({
  workdir = ".",
  repo = process.env.GITHUB_REPOSITORY ?? "local/repo",
  pr = null,
  baseRef = "origin/main",
  headRef = "HEAD",
  headShaOverride = null,
  baseManifestPath = null,
  changedFilesOverride = null,
  seamOnly = false,
  skipInstall = false,
  skipAudit = false,
  outPacket = null,
  outSummary = null,
  stage = "stage1",
} = {}) {
  const cwd = resolve(workdir);
  const manifestPath = baseManifestPath ? resolve(baseManifestPath) : resolve(cwd, "levi.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`Missing manifest at ${manifestPath}`);
  }
  const manifest = parseManifestFile(manifestPath);
  const headSha =
    typeof headShaOverride === "string" && /^[0-9a-f]{40}$/i.test(headShaOverride.trim())
      ? headShaOverride.trim().toLowerCase()
      : readHeadSha(cwd);
  const diffLookup = changedFilesOverride
    ? { ok: true, entries: changedFilesOverride }
    : listChangedEntries(cwd, baseRef, headRef);

  const steps = [];
  const failures = [];
  let failedStage = null;
  let needsHuman = false;

  // 1. Seam Guard (Loop B protection + .github/ & symlink/submodule protection). Fail-closed on diff errors.
  const seamStart = Date.now();
  let seamGuard;
  if (!diffLookup.ok && manifest.mode === "custom_fork") {
    seamGuard = {
      status: "failed",
      mode: manifest.mode,
      checked_files: 0,
      seam_files: [],
      core_patch_files: [],
      manifest_modified: false,
      violations: [
        {
          kind: "seam_violation",
          file: null,
          line: null,
          message: `Seam Guard failed closed: unable to compute diff between "${baseRef}" and "${headRef}" (${diffLookup.error}).`,
          repro_cmd: `git fetch origin ${baseRef.replace(/^origin\//, "")}`,
          fix_hint: "Ensure checkout fetches base branch history (fetch-depth: 0) before running Levi Stage 1.",
        },
      ],
    };
  } else {
    seamGuard = evaluateSeamGuard(manifest, diffLookup.entries);
  }

  steps.push({
    name: "seam-guard",
    status: seamGuard.status === "failed" ? "failed" : seamGuard.status === "not_applicable" ? "skipped" : "passed",
    duration_ms: Date.now() - seamStart,
  });
  if (seamGuard.status === "failed") {
    failedStage = "seam_violation";
    failures.push(...seamGuard.violations);
  }

  // 1b. If PR modified levi.json, validate HEAD levi.json strictly and flag security-sensitive manifest edits.
  if (seamGuard.manifest_modified) {
    const headManifestPath = resolve(cwd, "levi.json");
    try {
      const headManifest = parseManifestFile(headManifestPath);
      if (baseManifestPath) {
        const sensitiveKeys = detectSensitiveManifestChanges(manifest, headManifest);
        if (sensitiveKeys.length > 0) {
          needsHuman = true;
          failures.push({
            kind: "manifest_change",
            file: "levi.json",
            line: 1,
            message: `PR modifies security-sensitive levi.json field(s): ${sensitiveKeys.join(", ")}.`,
            repro_cmd: "git diff -- levi.json",
            fix_hint: "Have a maintainer review and approve manifest policy changes.",
          });
        }
      }
    } catch (err) {
      failedStage = failedStage ?? "manifest";
      failures.push({
        kind: "manifest",
        file: "levi.json",
        line: 1,
        message: redactText(err instanceof Error ? err.message : String(err), 200),
        repro_cmd: "npx levi-verify --seam-only",
        fix_hint: "Fix levi.json schema errors before pushing.",
      });
    }
  }

  // 2. Deterministic install + allowlisted package.json scripts.
  // Fail fast: do NOT execute untrusted install/scripts after a Seam Guard or manifest failure.
  if (!seamOnly && failedStage === null) {
    const pkgPath = resolve(cwd, "package.json");
    let pkg = { scripts: {} };
    let pkgInvalid = false;
    if (existsSync(pkgPath)) {
      try {
        const stat = lstatSync(pkgPath);
        if (stat.isSymbolicLink() || !stat.isFile()) {
          throw new Error("package.json must be a regular file.");
        }
        pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
      } catch (err) {
        pkgInvalid = true;
        failedStage = "package_json";
        steps.push({ name: "package.json", status: "failed", duration_ms: 0 });
        failures.push({
          kind: "package_json",
          file: "package.json",
          line: 1,
          message: redactText(err instanceof Error ? err.message : String(err), 200),
          repro_cmd: "node -e 'JSON.parse(require(\"fs\").readFileSync(\"package.json\",\"utf8\"))'",
          fix_hint: "Repair invalid package.json syntax.",
        });
      }
    }

    const runner = resolveScriptRunner(manifest.verify.profile, cwd);

    if (!pkgInvalid && !skipInstall && existsSync(pkgPath)) {
      const res = runCmd(runner.cmd, [...runner.prefix, ...runner.installArgs], cwd, 240_000, runner.extraEnv);
      steps.push({ name: "install", status: res.exitCode === 0 ? "passed" : "failed", duration_ms: res.durationMs });
      if (res.exitCode !== 0) {
        failedStage = "install";
        failures.push(...extractFailureDiagnostics(`${res.stdout}\n${res.stderr}\n${res.error ?? ""}`, "install", `${runner.label} ${runner.installArgs.join(" ")}`));
      }
    }

    if (!pkgInvalid && failedStage === null) {
      for (const stepName of manifest.verify.steps) {
        if (!pkg.scripts || !Object.hasOwn(pkg.scripts, stepName)) {
          steps.push({ name: stepName, status: "failed", duration_ms: 0 });
          failedStage = stepName;
          failures.push({
            kind: stepName,
            file: "package.json",
            line: 1,
            message: `Declared verify step "${stepName}" is missing from package.json scripts.`,
            repro_cmd: `${runner.label} run ${stepName}`,
            fix_hint: `Add "${stepName}" to package.json scripts or update levi.json verify.steps.`,
          });
          break;
        }
        const res = runCmd(runner.cmd, [...runner.prefix, "run", stepName], cwd, 300_000, runner.extraEnv);
        steps.push({ name: stepName, status: res.exitCode === 0 ? "passed" : "failed", duration_ms: res.durationMs });
        if (res.exitCode !== 0) {
          failedStage = stepName;
          failures.push(...extractFailureDiagnostics(`${res.stdout}\n${res.stderr}\n${res.error ?? ""}`, stepName, `${runner.label} run ${stepName}`));
          break;
        }
      }
    }

    if (!pkgInvalid && !skipAudit && failedStage === null) {
      const hasNpmLock = existsSync(resolve(cwd, "package-lock.json"));
      const hasPnpmLock = existsSync(resolve(cwd, "pnpm-lock.yaml"));
      if (runner.label === "pnpm" && hasPnpmLock) {
        const res = runCmd("pnpm", ["audit", "--prod", "--audit-level=high"], cwd, 60_000);
        steps.push({ name: "audit", status: res.exitCode === 0 ? "passed" : "failed", duration_ms: res.durationMs });
        if (res.exitCode !== 0) {
          failedStage = "security";
          failures.push({
            kind: "security",
            file: "pnpm-lock.yaml",
            line: 1,
            message: redactText(res.stdout || res.stderr || "High/critical vulnerability found by pnpm audit.", 200, { keepTail: true }),
            repro_cmd: "pnpm audit --prod --audit-level=high",
            fix_hint: "Upgrade the affected production dependency and regenerate pnpm-lock.yaml.",
          });
        }
      } else if (hasNpmLock) {
        const res = runCmd("npm", ["audit", "--omit=dev", "--audit-level=high"], cwd, 60_000);
        steps.push({ name: "audit", status: res.exitCode === 0 ? "passed" : "failed", duration_ms: res.durationMs });
        if (res.exitCode !== 0) {
          failedStage = "security";
          failures.push({
            kind: "security",
            file: "package-lock.json",
            line: 1,
            message: redactText(res.stdout || res.stderr || "High/critical vulnerability found by npm audit.", 200, { keepTail: true }),
            repro_cmd: "npm audit --omit=dev --audit-level=high",
            fix_hint: "Upgrade the affected production dependency and regenerate package-lock.json.",
          });
        }
      }
    }
  }

  const verdict = failedStage !== null ? "BLOCKED" : needsHuman ? "NEEDS_HUMAN" : "PASS";
  const packet = buildAgentPacket({
    repo,
    pr,
    headSha,
    mode: manifest.mode,
    stage,
    verdict,
    failedStage: failedStage ?? (needsHuman ? "manifest_change" : null),
    costUsd: 0,
    steps,
    seamGuard,
    failures,
  });
  const markdown = renderPacketMarkdown(packet);

  if (outPacket) writeFileSync(resolve(outPacket), `${JSON.stringify(packet, null, 2)}\n`, "utf8");
  if (outSummary) writeFileSync(resolve(outSummary), `${markdown}\n`, "utf8");

  return { packet, markdown };
}

function isDirectCliRun() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(process.argv[1]));
  } catch {
    return false;
  }
}

if (isDirectCliRun()) {
  const { values } = parseArgs({
    strict: true,
    options: {
      workdir: { type: "string", default: "." },
      repo: { type: "string" },
      pr: { type: "string" },
      base: { type: "string", default: "origin/main" },
      head: { type: "string", default: "HEAD" },
      "head-sha": { type: "string" },
      "base-manifest": { type: "string" },
      "seam-only": { type: "boolean", default: false },
      "skip-install": { type: "boolean", default: false },
      "skip-audit": { type: "boolean", default: false },
      "out-packet": { type: "string" },
      "out-summary": { type: "string" },
      stage: { type: "string", default: "stage1" },
      "report-oidc": { type: "boolean", default: false },
      "levi-url": { type: "string" },
      json: { type: "boolean", default: false },
    },
  });

  const prNum = values.pr ? Number.parseInt(values.pr, 10) : null;
  const { packet, markdown } = await runStage1({
    workdir: values.workdir,
    repo: values.repo ?? process.env.GITHUB_REPOSITORY ?? "local/repo",
    pr: Number.isInteger(prNum) ? prNum : null,
    baseRef: values.base,
    headRef: values.head,
    headShaOverride: values["head-sha"] ?? null,
    baseManifestPath: values["base-manifest"] ?? null,
    seamOnly: values["seam-only"],
    skipInstall: values["skip-install"],
    skipAudit: values["skip-audit"],
    outPacket: values["out-packet"] ?? null,
    outSummary: values["out-summary"] ?? null,
    stage: values.stage,
  });

  // OIDC reporting is ONLY enabled when explicitly requested (e.g., trusted scheduled maintain.yml), NEVER in untrusted PR runs.
  if (values["report-oidc"] && values["levi-url"]) {
    const oidc = await reportPacketViaOidc({ leviUrl: values["levi-url"], packet, markdown, stage: values.stage }).catch((err) => ({
      sent: false,
      reason: err instanceof Error ? err.message : String(err),
    }));
    if (!oidc.sent) {
      process.stderr.write(`Levi OIDC report skipped/failed: ${oidc.reason ?? "unknown"}\n`);
    }
  }

  if (values.json) {
    process.stdout.write(`${JSON.stringify(packet)}\n`);
  } else {
    process.stdout.write(`${markdown}\n`);
  }
  process.exitCode = packet.verdict === "PASS" ? 0 : 1;
}
