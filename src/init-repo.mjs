#!/usr/bin/env node
// Declarative repo initializer for Levi Factory (`levi-init`).
// Inspects a local repository and scaffolds `levi.json`, `CUSTOMIZE.md`, `.github/workflows/levi.yml`,
// and `.github/workflows/levi-stage2.yml` for either Loop A (`upstream`) or Loop B (`custom_fork`).
// Security invariants: never follows symlinks (existing, dangling, or parent dirs) on reads or writes,
// bounds package.json reads to 256 KiB, and strictly validates git branch names and release action refs.

import { closeSync, constants as fsConstants, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { parseManifest } from "./manifest.mjs";

const SAFE_BRANCH_PATTERN = /^[a-zA-Z0-9._/-]{1,120}$/;
const SAFE_REPO_PATTERN = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
const SAFE_ACTION_REF_PATTERN = /^(?:v\d{1,4}(?:\.\d{1,4}\.\d{1,4})?|[0-9a-f]{40})$/i;
const PREFERRED_VERIFY_SCRIPTS = ["test:brand", "lint", "typecheck", "types", "test", "build"];
const MAX_PACKAGE_JSON_BYTES = 256 * 1024;

function isSafeBranchName(branch) {
  if (typeof branch !== "string" || !SAFE_BRANCH_PATTERN.test(branch)) return false;
  if (branch.startsWith("-") || branch.startsWith("/") || branch.endsWith("/") || branch.startsWith(".") || branch.endsWith(".")) {
    return false;
  }
  if (branch.endsWith(".lock") || branch.includes("..") || branch.includes("//") || branch.includes("@{")) return false;
  const parts = branch.split("/");
  if (parts.some((seg) => !seg || seg === "." || seg === ".." || seg.startsWith(".") || seg.endsWith(".lock"))) return false;
  return true;
}

function lstatOrNull(absPath) {
  try {
    return lstatSync(absPath);
  } catch (err) {
    if (err && typeof err === "object" && err.code === "ENOENT") return null;
    throw err;
  }
}

function isInsideRoot(rootReal, candidateReal) {
  const rel = relative(rootReal, candidateReal);
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith(sep));
}

// Walks every component under `rootReal` via lstatSync (never follows symlinks).
// Returns the leaf lstat entry if present, or null if absent; throws on any symlink or unexpected parent type.
function inspectSafePath(rootReal, relPath) {
  const segments = relPath.split("/").filter(Boolean);
  let current = rootReal;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === "." || seg === "..") {
      throw new Error(`Refused traversal segment in "${relPath}".`);
    }
    current = resolve(current, seg);
    const stat = lstatOrNull(current);
    if (!stat) return { exists: false, stat: null, absPath: resolve(rootReal, relPath) };
    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link at "${segments.slice(0, i + 1).join("/")}".`);
    }
    if (i < segments.length - 1 && !stat.isDirectory()) {
      throw new Error(`Expected directory at "${segments.slice(0, i + 1).join("/")}".`);
    }
    if (i === segments.length - 1) {
      return { exists: true, stat, absPath: current };
    }
  }
  return { exists: false, stat: null, absPath: resolve(rootReal, relPath) };
}

function readSafeRegularFile(rootReal, relPath, maxBytes = MAX_PACKAGE_JSON_BYTES) {
  const info = inspectSafePath(rootReal, relPath);
  if (!info.exists) return null;
  if (!info.stat.isFile()) return null;
  if (info.stat.size > maxBytes) {
    throw new Error(`Refusing to read "${relPath}" larger than ${maxBytes} bytes.`);
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  const fd = openSync(info.absPath, flags);
  try {
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

function detectPackageProfile(rootReal) {
  let hasPnpm = false;
  let hasYarn = false;
  try {
    const lockInfo = inspectSafePath(rootReal, "pnpm-lock.yaml");
    hasPnpm = lockInfo.exists && lockInfo.stat.isFile();
  } catch {
    hasPnpm = false;
  }
  try {
    const yarnLock = inspectSafePath(rootReal, "yarn.lock");
    hasYarn = yarnLock.exists && yarnLock.stat.isFile();
  } catch {
    hasYarn = false;
  }
  const profile = hasPnpm ? "pnpm-scripts" : hasYarn ? "yarn-scripts" : "npm-scripts";
  let steps = ["test"];
  let deployKind = "none";
  let deployOutputDir = null;
  try {
    const rawPkg = readSafeRegularFile(rootReal, "package.json", MAX_PACKAGE_JSON_BYTES);
    if (rawPkg) {
      const pkg = JSON.parse(rawPkg);
      const scripts = pkg?.scripts && typeof pkg.scripts === "object" ? pkg.scripts : {};
      const matched = PREFERRED_VERIFY_SCRIPTS.filter((name) => Object.hasOwn(scripts, name));
      if (matched.length > 0) steps = matched.slice(0, 6);
      const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
      if (Object.hasOwn(deps, "next")) {
        deployKind = "next-starter";
        deployOutputDir = ".next";
      }
    }
  } catch {
    // Fall back to default verify step if package.json is unreadable or unsafe.
  }
  return { profile, steps, deploy: { kind: deployKind, output_dir: deployOutputDir, env_required: [] } };
}

function detectDefaultSeams(rootReal) {
  const seams = [];
  const check = (relPath, kind) => {
    try {
      const info = inspectSafePath(rootReal, relPath);
      return info.exists && (kind === "file" ? info.stat.isFile() : info.stat.isDirectory());
    } catch {
      return false;
    }
  };
  if (check("custom/brand.ts", "file")) {
    seams.push({ path: "custom/brand.ts", role: "branding", description: "Brand name, colors, currency, and defaults" });
  }
  if (check("custom/templates", "dir")) {
    seams.push({ path: "custom/templates/**", role: "templates", description: "Custom layouts and templates" });
  }
  if (seams.length === 0 && check("custom", "dir")) {
    seams.push({ path: "custom/**", role: "extensions", description: "Fork-owned customization seam" });
  }
  return seams;
}

export function generateRepoScaffold({
  workdir = ".",
  mode = "upstream",
  upstreamRepo = null,
  pinnedSha = null,
  defaultBranch = "main",
  actionRef = "v1",
  listed = false,
  autoByok = true,
} = {}) {
  const rootReal = realpathSync(resolve(workdir));
  if (mode !== "upstream" && mode !== "custom_fork") {
    throw new Error(`Invalid mode "${String(mode)}"; expected "upstream" or "custom_fork".`);
  }
  if (!isSafeBranchName(defaultBranch)) {
    throw new Error(`Invalid defaultBranch "${String(defaultBranch)}".`);
  }
  if (typeof actionRef !== "string" || !SAFE_ACTION_REF_PATTERN.test(actionRef)) {
    throw new Error(`Invalid actionRef "${String(actionRef)}"; expected release tag (v1, v0.2.0) or 40-char SHA.`);
  }
  if (mode === "custom_fork" && (typeof upstreamRepo !== "string" || !SAFE_REPO_PATTERN.test(upstreamRepo))) {
    throw new Error('mode="custom_fork" requires --upstream <owner/repo>.');
  }

  const { profile, steps, deploy } = detectPackageProfile(rootReal);
  const seams = detectDefaultSeams(rootReal);

  const manifestCandidate = {
    $schema: "https://levi.zahyo.tech/schemas/levi.v1.json",
    schema: "levi.v1",
    mode,
    ...(mode === "custom_fork"
      ? {
          upstream: {
            repo: upstreamRepo.toLowerCase(),
            ...(pinnedSha ? { pinned_sha: String(pinnedSha).toLowerCase() } : {}),
            auto_sync: "pr",
          },
        }
      : {}),
    customization: {
      seams,
      core_patches: [],
      guide: "CUSTOMIZE.md",
    },
    verify: {
      runtime: "node-24",
      profile,
      steps,
    },
    deploy,
    factory: {
      listed: Boolean(listed),
      open_tasks_label: "levi-open",
    },
  };

  // Validate strictly against levi.v1 schema before emitting.
  const manifest = parseManifest(manifestCandidate);

  const stage1Workflow = [
    "name: Levi Stage 1",
    "",
    "on:",
    "  pull_request:",
    "    types: [opened, synchronize, reopened]",
    "  push:",
    `    branches: [${JSON.stringify(defaultBranch)}]`,
    "",
    "jobs:",
    "  verify:",
    `    uses: zahyo-tech/levi-action/.github/workflows/verify-stage1.yml@${actionRef}`,
    "    with:",
    `      action_ref: ${JSON.stringify(actionRef)}`,
    "    permissions:",
    "      contents: read",
    "",
  ].join("\n");

  const stage2Workflow = [
    "name: Levi Stage 2",
    "",
    "on:",
    "  workflow_run:",
    '    workflows: ["Levi Stage 1"]',
    "    types: [completed]",
    "",
    "jobs:",
    "  gate:",
    `    uses: zahyo-tech/levi-action/.github/workflows/verify-stage2.yml@${actionRef}`,
    "    with:",
    "      stage1_run_id: ${{ github.event.workflow_run.id }}",
    `      policy_only: ${autoByok ? "false" : "true"}`,
    `      auto_byok: ${autoByok ? "true" : "false"}`,
    `      action_ref: ${JSON.stringify(actionRef)}`,
    "    secrets:",
    "      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}",
    "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}",
    "    permissions:",
    "      contents: read",
    "      actions: read",
    "      pull-requests: read",
    "      id-token: write",
    "",
  ].join("\n");

  const syncWorkflow = [
    "name: Levi Upstream Sync",
    "",
    "on:",
    "  schedule:",
    '    - cron: "0 9 * * 1"',
    "  workflow_dispatch:",
    "",
    "jobs:",
    "  sync:",
    `    uses: zahyo-tech/levi-action/.github/workflows/sync-upstream.yml@${actionRef}`,
    "    with:",
    `      upstream_branch: ${JSON.stringify(defaultBranch)}`,
    `      action_ref: ${JSON.stringify(actionRef)}`,
    "    permissions:",
    "      contents: write",
    "      pull-requests: write",
    "",
  ].join("\n");

  const customizeGuide = [
    "# Customization Guide",
    "",
    "This repository uses `levi.json` to keep customizations isolated from upstream core files so upstream updates merge cleanly.",
    "",
    "## Editable seams",
    "",
    ...(seams.length > 0
      ? seams.map((s) => `- \`${s.path}\` (${s.role})${s.description ? ` — ${s.description}` : ""}`)
      : ["- Add safe customization paths under `customization.seams` in `levi.json`."]),
    "",
    "## Verification",
    "",
    `Run the declared checks (${steps.map((s) => `\`${profile === "pnpm-scripts" ? "pnpm" : profile === "yarn-scripts" ? "yarn" : "npm"} run ${s}\``).join(", ")}) before opening a pull request.`,
    "",
  ].join("\n");

  return {
    "levi.json": `${JSON.stringify({ $schema: "https://levi.zahyo.tech/schemas/levi.v1.json", ...manifest }, null, 2)}\n`,
    "CUSTOMIZE.md": customizeGuide,
    ".github/workflows/levi.yml": stage1Workflow,
    ".github/workflows/levi-stage2.yml": stage2Workflow,
    ".github/workflows/levi-sync.yml": syncWorkflow,
  };
}

function writeSafeRegularFile(rootReal, relPath, content, overwrite) {
  const info = inspectSafePath(rootReal, relPath);
  if (info.exists) {
    if (!info.stat.isFile()) {
      throw new Error(`Refusing to overwrite non-regular file "${relPath}".`);
    }
    if (!overwrite) {
      return false;
    }
  }

  // Create intermediate directories one segment at a time without following symlinks.
  const segments = relPath.split("/").filter(Boolean);
  let curDir = rootReal;
  for (let i = 0; i < segments.length - 1; i += 1) {
    curDir = resolve(curDir, segments[i]);
    const st = lstatOrNull(curDir);
    if (!st) {
      mkdirSync(curDir);
    } else if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing unsafe parent path "${segments.slice(0, i + 1).join("/")}".`);
    }
  }

  const parentReal = realpathSync(dirname(info.absPath));
  if (!isInsideRoot(rootReal, parentReal)) {
    throw new Error(`Target parent directory escapes workdir for "${relPath}".`);
  }

  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const flags = overwrite
    ? fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | noFollow
    : fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollow;

  const fd = openSync(info.absPath, flags, 0o644);
  try {
    writeSync(fd, content, 0, "utf8");
  } finally {
    closeSync(fd);
  }
  return true;
}

export function initRepo(options = {}) {
  const rootReal = realpathSync(resolve(options.workdir ?? "."));
  const overwrite = Boolean(options.overwrite);
  const files = generateRepoScaffold({ ...options, workdir: rootReal });
  const written = [];
  const skipped = [];

  for (const [relPath, content] of Object.entries(files)) {
    const didWrite = writeSafeRegularFile(rootReal, relPath, content, overwrite);
    if (didWrite) written.push(relPath);
    else skipped.push(relPath);
  }

  return { written, skipped, files };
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
      help: { type: "boolean", short: "h", default: false },
      workdir: { type: "string", default: "." },
      mode: { type: "string", default: "upstream" },
      upstream: { type: "string" },
      "pinned-sha": { type: "string" },
      branch: { type: "string", default: "main" },
      "action-ref": { type: "string", default: "v1" },
      listed: { type: "boolean", default: false },
      overwrite: { type: "boolean", default: false },
      json: { type: "boolean", default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        "Usage: levi-init [options]",
        "",
        "Scaffold levi.json, CUSTOMIZE.md, and Levi Stage 1 / Stage 2 workflows.",
        "",
        "Options:",
        "  --workdir <dir>        Target repository directory (default: .)",
        "  --mode <mode>          upstream | custom_fork (default: upstream)",
        "  --upstream <owner/repo> Required when --mode custom_fork",
        "  --pinned-sha <sha>     Optional 40-char upstream commit SHA",
        "  --branch <name>        Default branch name (default: main)",
        "  --action-ref <ref>     levi-action release tag or 40-char SHA (default: v1)",
        "  --listed               List public repo in Levi Factory directory",
        "  --overwrite            Overwrite existing generated files (never follows symlinks)",
        "  --json                 Emit JSON summary",
        "  -h, --help             Show this help message",
        "",
      ].join("\n"),
    );
    process.exit(0);
  }

  const result = initRepo({
    workdir: values.workdir,
    mode: values.mode,
    upstreamRepo: values.upstream ?? null,
    pinnedSha: values["pinned-sha"] ?? null,
    defaultBranch: values.branch,
    actionRef: values["action-ref"],
    listed: values.listed,
    overwrite: values.overwrite,
  });

  if (values.json) {
    process.stdout.write(`${JSON.stringify({ written: result.written, skipped: result.skipped })}\n`);
  } else {
    process.stdout.write(`Written: ${result.written.join(", ") || "(none)"}\nSkipped: ${result.skipped.join(", ") || "(none)"}\n`);
  }
}
