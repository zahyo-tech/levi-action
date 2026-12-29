#!/usr/bin/env node
// Loop B Upstream Sync Engine: merges upstream core improvements into a custom_fork
// while preserving fork seams/manifest settings, guarding .github/ workflow changes,
// and emitting a compact Agent Conflict Packet whenever an explicit core_patch conflicts.

import { spawnSync } from "node:child_process";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { parseManifest, parseManifestFile } from "./manifest.mjs";
import { buildAgentPacket, redactText, renderPacketMarkdown } from "./packet.mjs";

const SAFE_BRANCH_PATTERN = /^[a-zA-Z0-9._/-]{1,120}$/;
const SHA_40_PATTERN = /^[0-9a-f]{40}$/i;

function isSafeBranchName(branch) {
  if (typeof branch !== "string" || !SAFE_BRANCH_PATTERN.test(branch)) return false;
  if (branch.startsWith("-") || branch.startsWith("/") || branch.endsWith("/")) return false;
  if (branch.includes("..") || branch.includes(":") || branch.includes("@{") || branch.includes("//")) return false;
  return true;
}

function validateUpstreamUrl(url, { allowLocalUpstream = false } = {}) {
  if (typeof url !== "string" || !url.trim() || url.startsWith("-")) {
    throw new Error("Invalid upstreamUrl.");
  }
  const trimmed = url.trim();
  if (/^https:\/\/[a-zA-Z0-9.-]+(?:\/[a-zA-Z0-9._/-]+)?$/.test(trimmed)) {
    return trimmed;
  }
  if (allowLocalUpstream && !trimmed.includes("::") && !trimmed.startsWith("ext:")) {
    return resolve(trimmed);
  }
  throw new Error(`Refused non-HTTPS upstream URL "${trimmed}". Pass --allow-local-upstream only for local tests.`);
}

function git(cwd, args) {
  const res = spawnSync("git", args, { cwd, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  return { ok: res.status === 0, status: res.status ?? 1, stdout: (res.stdout ?? "").trim(), stderr: (res.stderr ?? "").trim() };
}

function gitRawZ(cwd, args) {
  const res = spawnSync("git", ["-c", "core.quotePath=false", ...args], { cwd, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  if (res.status !== 0) return { ok: false, files: [], stderr: (res.stderr ?? "").trim() };
  return { ok: true, files: (res.stdout ?? "").split("\0").filter(Boolean), stderr: "" };
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

// Deterministic levi.json reconciliation used identically on both clean merges and manifest-only conflicts:
// union-merges seams (preserving all fork-added seams), preserves fork mode/upstream/core_patches/deploy/factory,
// and validates the result strictly with parseManifest().
function reconcileForkManifest(forkManifest, upstreamCandidate, upstreamSha) {
  const upstreamObj = isPlainObject(upstreamCandidate) ? upstreamCandidate : {};
  const upstreamSeams = Array.isArray(upstreamObj?.customization?.seams) ? upstreamObj.customization.seams : [];
  const forkSeams = Array.isArray(forkManifest?.customization?.seams) ? forkManifest.customization.seams : [];
  const byPath = new Map();
  for (const s of upstreamSeams) {
    if (isPlainObject(s) && typeof s.path === "string") byPath.set(s.path, s);
  }
  for (const s of forkSeams) {
    if (isPlainObject(s) && typeof s.path === "string") byPath.set(s.path, s);
  }
  const merged = {
    schema: "levi.v1",
    mode: "custom_fork",
    upstream: {
      ...(forkManifest.upstream ?? {}),
      pinned_sha: upstreamSha,
    },
    customization: {
      seams: [...byPath.values()],
      core_patches: forkManifest.customization?.core_patches ?? [],
      guide: forkManifest.customization?.guide ?? upstreamObj?.customization?.guide ?? "CUSTOMIZE.md",
    },
    verify: forkManifest.verify,
    deploy: forkManifest.deploy,
    factory: forkManifest.factory,
  };
  return parseManifest(merged);
}

function writeOutputs(packet, markdown, outPacket, outSummary) {
  if (outPacket) writeFileSync(resolve(outPacket), `${JSON.stringify(packet, null, 2)}\n`, "utf8");
  if (outSummary) writeFileSync(resolve(outSummary), `${markdown}\n`, "utf8");
}

export function runUpstreamSync({
  workdir = ".",
  upstreamUrl,
  upstreamBranch = "main",
  allowLocalUpstream = false,
  repo = process.env.GITHUB_REPOSITORY ?? "local/fork",
  outPacket = null,
  outSummary = null,
} = {}) {
  const cwd = resolve(workdir);
  if (!isSafeBranchName(upstreamBranch)) {
    throw new Error(`Invalid upstream branch name "${upstreamBranch}".`);
  }

  // Fail fast if working tree is dirty so uncommitted work is never swept or destroyed.
  const dirtyCheck = git(cwd, ["status", "--porcelain"]);
  if (!dirtyCheck.ok) throw new Error(`git status failed: ${dirtyCheck.stderr}`);
  if (dirtyCheck.stdout.length > 0) {
    throw new Error("Working tree is dirty; commit or stash changes before running upstream sync.");
  }

  const manifestPath = resolve(cwd, "levi.json");
  const forkManifest = parseManifestFile(manifestPath);

  if (forkManifest.mode !== "custom_fork" || !forkManifest.upstream?.repo) {
    throw new Error('Upstream sync only applies to repos with mode="custom_fork" and upstream.repo.');
  }

  const remoteUrl = validateUpstreamUrl(upstreamUrl ?? `https://github.com/${forkManifest.upstream.repo}.git`, {
    allowLocalUpstream,
  });

  const existing = git(cwd, ["remote", "get-url", "levi-upstream"]);
  const remoteRes = existing.ok
    ? git(cwd, ["remote", "set-url", "levi-upstream", remoteUrl])
    : git(cwd, ["remote", "add", "levi-upstream", remoteUrl]);
  if (!remoteRes.ok) throw new Error(`git remote configure failed: ${remoteRes.stderr}`);

  const fetched = git(cwd, ["fetch", "--no-tags", "levi-upstream", "--", `refs/heads/${upstreamBranch}`]);
  if (!fetched.ok) throw new Error(`git fetch upstream failed: ${fetched.stderr}`);

  const shaRes = git(cwd, ["rev-parse", "FETCH_HEAD"]);
  if (!shaRes.ok || !SHA_40_PATTERN.test(shaRes.stdout)) {
    throw new Error(`Unable to resolve valid 40-char upstream SHA: ${shaRes.stderr}`);
  }
  const upstreamSha = shaRes.stdout.toLowerCase();

  const headRes = git(cwd, ["rev-parse", "HEAD"]);
  if (!headRes.ok || !SHA_40_PATTERN.test(headRes.stdout)) {
    throw new Error(`Unable to resolve valid 40-char HEAD SHA: ${headRes.stderr}`);
  }
  const currentHead = headRes.stdout.toLowerCase();

  const isAncestor = git(cwd, ["merge-base", "--is-ancestor", upstreamSha, "HEAD"]);
  if (isAncestor.ok) {
    const packet = buildAgentPacket({
      repo,
      headSha: currentHead,
      mode: "custom_fork",
      stage: "sync",
      verdict: "PASS",
      steps: [{ name: "upstream-sync", status: "skipped", duration_ms: 0 }],
      nextAction: { kind: "up_to_date", why: `Already synced with upstream ${upstreamSha.slice(0, 10)}.` },
    });
    const markdown = renderPacketMarkdown(packet);
    writeOutputs(packet, markdown, outPacket, outSummary);
    return { status: "up_to_date", upstreamSha, branch: null, packet, markdown };
  }

  // Detect whether upstream touches .github/ workflows before merging (fail closed if git diff errors).
  const upstreamDiff = gitRawZ(cwd, ["diff", "--name-only", "-z", `${currentHead}...${upstreamSha}`, "--"]);
  if (!upstreamDiff.ok) {
    throw new Error(`Unable to inspect upstream diff for .github/ changes: ${upstreamDiff.stderr}`);
  }
  const workflowTouches = upstreamDiff.files.filter((f) => /^\.github(?:\/|$)/i.test(f));
  if (workflowTouches.length > 0) {
    const packet = buildAgentPacket({
      repo,
      headSha: currentHead,
      mode: "custom_fork",
      stage: "sync",
      verdict: "NEEDS_HUMAN",
      failedStage: "upstream_workflow_change",
      steps: [{ name: "upstream-sync", status: "failed", duration_ms: 0 }],
      failures: workflowTouches.slice(0, 5).map((file) => ({
        kind: "upstream_workflow_change",
        file,
        line: 1,
        message: `Upstream ${forkManifest.upstream.repo}@${upstreamSha.slice(0, 10)} modifies "${file}".`,
        repro_cmd: `git fetch levi-upstream && git diff HEAD...${upstreamSha.slice(0, 10)} -- .github/`,
        fix_hint: "Review and merge upstream .github/ changes manually with maintainer permissions.",
      })),
      nextAction: {
        kind: "await_human_review",
        why: `Upstream commit ${upstreamSha.slice(0, 10)} modifies ${workflowTouches.length} file(s) under .github/.`,
      },
    });
    const markdown = renderPacketMarkdown(packet);
    writeOutputs(packet, markdown, outPacket, outSummary);
    return { status: "needs_human", upstreamSha, branch: null, workflowFiles: workflowTouches, packet, markdown };
  }

  const syncBranch = `levi-sync/${upstreamSha.slice(0, 10)}`;
  const checkout = git(cwd, ["checkout", "-B", syncBranch]);
  if (!checkout.ok) throw new Error(`git checkout ${syncBranch} failed: ${checkout.stderr}`);

  const startedAt = Date.now();
  const merged = git(cwd, ["merge", "--no-edit", "--no-ff", upstreamSha]);
  const durationMs = Date.now() - startedAt;

  let mergeSucceeded = merged.ok;
  let upstreamManifestObj = null;
  const upstreamManifestShow = git(cwd, ["show", `${upstreamSha}:levi.json`]);
  if (upstreamManifestShow.ok) {
    try {
      upstreamManifestObj = JSON.parse(upstreamManifestShow.stdout);
    } catch {
      upstreamManifestObj = null;
    }
  }

  // If the ONLY conflict is levi.json, reconcile it deterministically while preserving fork seams & policy.
  if (!mergeSucceeded) {
    const unmergedCheck = gitRawZ(cwd, ["diff", "--name-only", "--diff-filter=U", "-z"]);
    if (unmergedCheck.ok && unmergedCheck.files.length === 1 && unmergedCheck.files[0] === "levi.json") {
      const reconciled = reconcileForkManifest(forkManifest, upstreamManifestObj, upstreamSha);
      writeFileSync(manifestPath, `${JSON.stringify(reconciled, null, 2)}\n`, "utf8");
      const addRes = git(cwd, ["add", "--", "levi.json"]);
      if (!addRes.ok) throw new Error(`git add levi.json failed: ${addRes.stderr}`);
      const commitRes = git(cwd, ["commit", "--no-edit"]);
      if (commitRes.ok) mergeSucceeded = true;
    }
  }

  if (mergeSucceeded) {
    const reconciled = reconcileForkManifest(forkManifest, upstreamManifestObj, upstreamSha);
    writeFileSync(manifestPath, `${JSON.stringify(reconciled, null, 2)}\n`, "utf8");
    const addRes = git(cwd, ["add", "--", "levi.json"]);
    if (!addRes.ok) throw new Error(`git add levi.json failed: ${addRes.stderr}`);
    const diffCheck = git(cwd, ["diff", "--cached", "--quiet"]);
    if (!diffCheck.ok) {
      const commitRes = git(cwd, ["commit", "-m", `chore(levi-sync): pin upstream ${upstreamSha.slice(0, 10)}`]);
      if (!commitRes.ok) throw new Error(`git commit failed: ${commitRes.stderr}`);
    }
    const newHead = git(cwd, ["rev-parse", "HEAD"]).stdout.toLowerCase();
    const packet = buildAgentPacket({
      repo,
      headSha: newHead,
      mode: "custom_fork",
      stage: "sync",
      verdict: "PASS",
      steps: [{ name: "upstream-sync", status: "passed", duration_ms: durationMs }],
      nextAction: {
        kind: "verify_and_open_sync_pr",
        why: `Merged upstream ${forkManifest.upstream.repo}@${upstreamSha.slice(0, 10)} with 0 conflicts. Run Stage 1 verification and open [levi-sync] PR.`,
      },
    });
    const markdown = renderPacketMarkdown(packet);
    writeOutputs(packet, markdown, outPacket, outSummary);
    return { status: "merged", upstreamSha, branch: syncBranch, headSha: newHead, packet, markdown };
  }

  // Merge conflict or non-conflict merge error: collect unmerged paths cleanly and abort.
  const unmergedRes = gitRawZ(cwd, ["diff", "--name-only", "--diff-filter=U", "-z"]);
  const unmerged = unmergedRes.ok ? unmergedRes.files : [];
  git(cwd, ["merge", "--abort"]);
  git(cwd, ["checkout", "-"]);

  const safeReproCmd = `git fetch levi-upstream ${upstreamBranch} && git merge ${upstreamSha.slice(0, 10)}`;
  const failures =
    unmerged.length > 0
      ? unmerged.map((file) => ({
          kind: "upstream_conflict",
          file,
          line: 1,
          message: `Merge conflict with upstream ${forkManifest.upstream.repo}@${upstreamSha.slice(0, 10)} in "${file}".`,
          repro_cmd: safeReproCmd,
          fix_hint: `Resolve conflict in "${file}" preserving your customization, or move the customization into a declared seam (${forkManifest.customization.seams.map((s) => s.path).join(", ") || "levi.json seams"}).`,
        }))
      : [
          {
            kind: "upstream_merge_error",
            file: null,
            line: null,
            message: redactText(merged.stderr || merged.stdout || "git merge failed without unmerged paths.", 200),
            repro_cmd: safeReproCmd,
            fix_hint: "Inspect git history relationship with upstream and resolve manually.",
          },
        ];

  const packet = buildAgentPacket({
    repo,
    headSha: currentHead,
    mode: "custom_fork",
    stage: "sync",
    verdict: "BLOCKED",
    failedStage: unmerged.length > 0 ? "upstream_conflict" : "upstream_merge_error",
    steps: [{ name: "upstream-sync", status: "failed", duration_ms: durationMs }],
    failures,
    nextAction: {
      kind: "resolve_upstream_conflict",
      why:
        unmerged.length > 0
          ? `Upstream sync conflicted on ${unmerged.length} file(s): ${unmerged.slice(0, 5).join(", ")}. Run your agent on this packet to reconcile cleanly.`
          : "Upstream merge failed cleanly; inspect git error in failure packet.",
    },
  });
  const markdown = renderPacketMarkdown(packet);
  writeOutputs(packet, markdown, outPacket, outSummary);
  return { status: "conflict", upstreamSha, branch: null, conflicts: unmerged, packet, markdown };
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
      "upstream-url": { type: "string" },
      "upstream-branch": { type: "string", default: "main" },
      "allow-local-upstream": { type: "boolean", default: false },
      repo: { type: "string" },
      "out-packet": { type: "string" },
      "out-summary": { type: "string" },
      json: { type: "boolean", default: false },
    },
  });
  const result = runUpstreamSync({
    workdir: values.workdir,
    upstreamUrl: values["upstream-url"],
    upstreamBranch: values["upstream-branch"],
    allowLocalUpstream: values["allow-local-upstream"],
    repo: values.repo ?? process.env.GITHUB_REPOSITORY ?? "local/fork",
    outPacket: values["out-packet"] ?? null,
    outSummary: values["out-summary"] ?? null,
  });
  process.stdout.write(values.json ? `${JSON.stringify(result.packet)}\n` : `${result.markdown}\n`);
  process.exitCode = result.status === "conflict" || result.status === "needs_human" ? 1 : 0;
}
