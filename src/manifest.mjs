// Strict, zero-dependency validator for declarative `levi.json` (`levi.v1`).
// Security invariant: NEVER permits arbitrary shell commands, symlinks, or path traversal.

import { lstatSync, readFileSync } from "node:fs";

const REPO_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,38})\/[a-z0-9._-]{1,100}$/i;
const SHA_PATTERN = /^[0-9a-f]{40}$/i;
const SCRIPT_NAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,63}$/;
const LABEL_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9:._ -]{0,49}$/;
const ENV_NAME_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
const SAFE_RELATIVE_PATH_PATTERN = /^[a-zA-Z0-9._/*-]{1,200}$/;

const ALLOWED_MODES = new Set(["upstream", "custom_fork"]);
const ALLOWED_AUTO_SYNC = new Set(["pr", "auto_patch", "manual"]);
const ALLOWED_SEAM_ROLES = new Set(["branding", "config", "extensions", "templates", "styles"]);
const ALLOWED_RUNTIMES = new Set(["node-24", "node-26"]);
const ALLOWED_PROFILES = new Set(["npm-scripts", "pnpm-scripts", "yarn-scripts"]);
const ALLOWED_OS = new Set(["any", "linux", "macos", "windows"]);
const ALLOWED_DEPLOY_KINDS = new Set(["static", "next-starter", "self-host", "none"]);
const ALLOWED_TRIGGERS = new Set(["maintainer", "trusted_claims", "off"]);
const ALLOWED_SCHEDULES = new Set(["weekly", "daily", "off"]);

export const MAX_MANIFEST_BYTES = 32_768;

export class ManifestError extends Error {
  constructor(message, issues = []) {
    super(message);
    this.name = "ManifestError";
    this.issues = issues;
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function isSafeRelativeGlob(value, { allowWildcards = true } = {}) {
  if (typeof value !== "string" || !SAFE_RELATIVE_PATH_PATTERN.test(value)) return false;
  if (value.startsWith("/") || value.startsWith("\\") || value.endsWith("/")) return false;
  if (value.includes("//") || value.includes("\0")) return false;
  if (!allowWildcards && value.includes("*")) return false;

  const segments = value.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) return false;
  // Never permit targeting Git metadata or GitHub workflows/config as a seam or guide.
  const firstLower = segments[0].toLowerCase();
  if (firstLower === ".git" || firstLower === ".github") return false;
  // Reject bare catch-all globs (`**` or `*`) that defeat Seam Guard.
  if (value === "**" || value === "*" || segments.every((seg) => seg === "**" || seg === "*")) return false;

  // Cap wildcards so glob matching stays strictly linear-time.
  const stars = (value.match(/\*/g) || []).length;
  return stars <= 4;
}

export function normalizeRepo(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  if (!REPO_PATTERN.test(trimmed)) return null;
  const [, name] = trimmed.split("/");
  if (!name || name === "." || name === ".." || name.includes("..")) return null;
  return trimmed;
}

export function parseManifestFile(filePath) {
  let stat;
  try {
    stat = lstatSync(filePath);
  } catch (err) {
    throw new ManifestError(`Unable to read manifest at ${filePath}: ${err.message}`, ["missing file"]);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new ManifestError("levi.json must be a regular file (symlinks are forbidden).", ["symlink rejected"]);
  }
  if (stat.size > MAX_MANIFEST_BYTES) {
    throw new ManifestError("levi.json exceeds 32 KiB limit.", ["file too large"]);
  }
  return parseManifest(readFileSync(filePath, "utf8"));
}

export function parseManifest(raw) {
  const issues = [];
  let data = raw;
  if (typeof raw === "string") {
    if (Buffer.byteLength(raw, "utf8") > MAX_MANIFEST_BYTES) {
      throw new ManifestError("levi.json exceeds 32 KiB limit.", ["file too large"]);
    }
    try {
      data = JSON.parse(raw);
    } catch (err) {
      throw new ManifestError(`levi.json is not valid JSON: ${err.message}`, ["invalid json"]);
    }
  } else {
    const serialized = JSON.stringify(raw ?? null);
    if (typeof serialized === "string" && Buffer.byteLength(serialized, "utf8") > MAX_MANIFEST_BYTES) {
      throw new ManifestError("levi.json exceeds 32 KiB limit.", ["file too large"]);
    }
  }

  if (!isPlainObject(data)) {
    throw new ManifestError("levi.json root must be a JSON object.", ["root must be object"]);
  }

  if (data.schema !== "levi.v1") {
    issues.push('schema must be "levi.v1"');
  }
  if (!ALLOWED_MODES.has(data.mode)) {
    issues.push('mode must be "upstream" or "custom_fork"');
  }

  let description = null;
  if (data.description !== undefined && data.description !== null) {
    if (typeof data.description !== "string" || /[\u0000-\u001f\u007f]/.test(data.description)) {
      issues.push("description must be a plain single-line string");
    } else {
      const cleaned = data.description.trim();
      if (cleaned.length > 200) issues.push("description must be at most 200 characters");
      else if (cleaned.length > 0) description = cleaned;
    }
  }

  let upstream = null;
  if (data.mode === "custom_fork" || data.upstream !== undefined) {
    if (!isPlainObject(data.upstream)) {
      issues.push("upstream object is required for custom_fork mode");
    } else {
      const repo = normalizeRepo(data.upstream.repo);
      if (!repo) issues.push("upstream.repo must be owner/name");
      const pinnedSha =
        typeof data.upstream.pinned_sha === "string" && SHA_PATTERN.test(data.upstream.pinned_sha)
          ? data.upstream.pinned_sha.toLowerCase()
          : null;
      if (data.upstream.pinned_sha !== undefined && data.upstream.pinned_sha !== null && !pinnedSha) {
        issues.push("upstream.pinned_sha must be a 40-char hex SHA");
      }
      const autoSync = data.upstream.auto_sync ?? "pr";
      if (!ALLOWED_AUTO_SYNC.has(autoSync)) {
        issues.push('upstream.auto_sync must be "pr", "auto_patch", or "manual"');
      }
      upstream = { repo, pinned_sha: pinnedSha, auto_sync: autoSync };
    }
  }

  const customizationRaw = data.customization === undefined ? {} : data.customization;
  if (!isPlainObject(customizationRaw)) {
    issues.push("customization must be an object");
  }
  const safeCustomization = isPlainObject(customizationRaw) ? customizationRaw : {};
  const rawSeams = Array.isArray(safeCustomization.seams) ? safeCustomization.seams : [];
  if (safeCustomization.seams !== undefined && !Array.isArray(safeCustomization.seams)) {
    issues.push("customization.seams must be an array");
  }
  if (rawSeams.length > 30) issues.push("customization.seams supports at most 30 entries");
  const seams = [];
  for (let i = 0; i < rawSeams.length; i += 1) {
    const entry = rawSeams[i];
    if (!isPlainObject(entry)) {
      issues.push(`customization.seams[${i}] must be an object`);
      continue;
    }
    if (!isSafeRelativeGlob(entry.path)) {
      issues.push(`customization.seams[${i}].path is invalid or unsafe`);
      continue;
    }
    const role = entry.role ?? "extensions";
    if (!ALLOWED_SEAM_ROLES.has(role)) {
      issues.push(`customization.seams[${i}].role must be one of ${[...ALLOWED_SEAM_ROLES].join(", ")}`);
      continue;
    }
    const description = typeof entry.description === "string" ? entry.description.trim().slice(0, 160) : "";
    seams.push({ path: entry.path, role, ...(description ? { description } : {}) });
  }

  const rawCorePatches = Array.isArray(safeCustomization.core_patches) ? safeCustomization.core_patches : [];
  if (safeCustomization.core_patches !== undefined && !Array.isArray(safeCustomization.core_patches)) {
    issues.push("customization.core_patches must be an array");
  }
  if (rawCorePatches.length > 20) issues.push("customization.core_patches supports at most 20 entries");
  const corePatches = [];
  for (let i = 0; i < rawCorePatches.length; i += 1) {
    if (!isSafeRelativeGlob(rawCorePatches[i])) {
      issues.push(`customization.core_patches[${i}] is invalid or unsafe`);
    } else {
      corePatches.push(rawCorePatches[i]);
    }
  }

  const guide = safeCustomization.guide ?? "CUSTOMIZE.md";
  if (
    typeof guide !== "string" ||
    !isSafeRelativeGlob(guide, { allowWildcards: false }) ||
    !/\.md$/i.test(guide)
  ) {
    issues.push("customization.guide must be a safe relative Markdown file path (.md)");
  }

  const verifyRaw = data.verify;
  if (!isPlainObject(verifyRaw)) {
    issues.push("verify must be an object");
  }
  const safeVerify = isPlainObject(verifyRaw) ? verifyRaw : {};
  const runtime = safeVerify.runtime ?? "node-24";
  if (!ALLOWED_RUNTIMES.has(runtime)) issues.push("verify.runtime must be node-24 or node-26");
  const profile = safeVerify.profile ?? "npm-scripts";
  if (!ALLOWED_PROFILES.has(profile)) issues.push("verify.profile must be npm-scripts, pnpm-scripts, or yarn-scripts");

  const rawSteps = Array.isArray(safeVerify.steps) ? safeVerify.steps : [];
  if (rawSteps.length === 0 || rawSteps.length > 10) {
    issues.push("verify.steps must contain 1 to 10 allowlisted package.json script names");
  }
  const steps = [];
  for (let i = 0; i < rawSteps.length; i += 1) {
    const step = rawSteps[i];
    if (typeof step !== "string" || !SCRIPT_NAME_PATTERN.test(step)) {
      issues.push(`verify.steps[${i}] must be a safe package.json script name (no shell commands)`);
    } else {
      steps.push(step);
    }
  }

  const reqRaw = safeVerify.requirements === undefined ? {} : safeVerify.requirements;
  if (!isPlainObject(reqRaw)) issues.push("verify.requirements must be an object");
  const safeReq = isPlainObject(reqRaw) ? reqRaw : {};
  const os = safeReq.os ?? "any";
  if (!ALLOWED_OS.has(os)) issues.push("verify.requirements.os must be any, linux, macos, or windows");
  const gpu = Boolean(safeReq.gpu ?? false);

  const deployRaw = data.deploy === undefined ? { kind: "none" } : data.deploy;
  if (!isPlainObject(deployRaw)) issues.push("deploy must be an object");
  const safeDeploy = isPlainObject(deployRaw) ? deployRaw : { kind: "none" };
  const deployKind = safeDeploy.kind ?? "none";
  if (!ALLOWED_DEPLOY_KINDS.has(deployKind)) {
    issues.push("deploy.kind must be static, next-starter, self-host, or none");
  }
  const outputDir = safeDeploy.output_dir ?? null;
  if (outputDir !== null && !isSafeRelativeGlob(outputDir, { allowWildcards: false })) {
    issues.push("deploy.output_dir must be a safe relative directory path");
  }
  const envRequired = [];
  if (safeDeploy.env_required !== undefined && !Array.isArray(safeDeploy.env_required)) {
    issues.push("deploy.env_required must be an array");
  }
  if (Array.isArray(safeDeploy.env_required)) {
    if (safeDeploy.env_required.length > 30) issues.push("deploy.env_required supports at most 30 names");
    for (const name of safeDeploy.env_required) {
      if (typeof name !== "string" || !ENV_NAME_PATTERN.test(name)) {
        issues.push(`deploy.env_required entry "${String(name)}" must be UPPER_SNAKE_CASE`);
      } else {
        envRequired.push(name);
      }
    }
  }

  const factoryRaw = data.factory === undefined ? {} : data.factory;
  if (!isPlainObject(factoryRaw)) issues.push("factory must be an object");
  const safeFactory = isPlainObject(factoryRaw) ? factoryRaw : {};
  const listed = Boolean(safeFactory.listed ?? false);
  const openTasksLabel = safeFactory.open_tasks_label ?? "levi-open";
  if (typeof openTasksLabel !== "string" || !LABEL_PATTERN.test(openTasksLabel)) {
    issues.push("factory.open_tasks_label must be a clean GitHub label name");
  }

  const s2Raw = safeFactory.stage2_review === undefined ? {} : safeFactory.stage2_review;
  if (!isPlainObject(s2Raw)) issues.push("factory.stage2_review must be an object");
  const safeS2 = isPlainObject(s2Raw) ? s2Raw : {};
  const trigger = safeS2.trigger ?? "maintainer";
  if (!ALLOWED_TRIGGERS.has(trigger)) issues.push("factory.stage2_review.trigger must be maintainer, trusted_claims, or off");
  const maxUsdPerPr = Number(safeS2.max_usd_per_pr ?? 0.65);
  const maxUsdPerDay = Number(safeS2.max_usd_per_day ?? 15);
  if (!Number.isFinite(maxUsdPerPr) || maxUsdPerPr < 0 || maxUsdPerPr > 5) {
    issues.push("factory.stage2_review.max_usd_per_pr must be between 0 and 5");
  }
  if (!Number.isFinite(maxUsdPerDay) || maxUsdPerDay < 0 || maxUsdPerDay > 100) {
    issues.push("factory.stage2_review.max_usd_per_day must be between 0 and 100");
  }

  const maintRaw = safeFactory.maintenance === undefined ? {} : safeFactory.maintenance;
  if (!isPlainObject(maintRaw)) issues.push("factory.maintenance must be an object");
  const safeMaint = isPlainObject(maintRaw) ? maintRaw : {};
  const schedule = safeMaint.schedule ?? "weekly";
  if (!ALLOWED_SCHEDULES.has(schedule)) issues.push("factory.maintenance.schedule must be weekly, daily, or off");
  const autoPr = Boolean(safeMaint.auto_pr ?? true);

  if (issues.length > 0) {
    throw new ManifestError(`Invalid levi.json: ${issues.join("; ")}`, issues);
  }

  return {
    schema: "levi.v1",
    mode: data.mode,
    ...(description ? { description } : {}),
    upstream,
    customization: {
      seams,
      core_patches: corePatches,
      guide,
    },
    verify: {
      runtime,
      profile,
      steps,
      requirements: { os, gpu },
    },
    deploy: {
      kind: deployKind,
      output_dir: outputDir,
      env_required: envRequired,
    },
    factory: {
      listed,
      open_tasks_label: openTasksLabel,
      stage2_review: {
        trigger,
        max_usd_per_pr: maxUsdPerPr,
        max_usd_per_day: maxUsdPerDay,
      },
      maintenance: {
        schedule,
        auto_pr: autoPr,
      },
    },
  };
}
