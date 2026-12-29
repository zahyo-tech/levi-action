// Linear-time, ReDoS-free Seam Guard for Loop B (custom_fork) repositories.
// Enforces that customizations live inside declared `customization.seams` (or explicit `core_patches`),
// rejects symlinks/submodules, and protects `.github/` & `.git/` so upstream syncs stay conflict-free.

const PROTECTED_PREFIX = /^(?:\.github|\.git)(?:\/|$)/i;

export function normalizeRepoPath(filePath) {
  let out = String(filePath ?? "").trim().replaceAll("\\", "/");
  while (out.startsWith("./") || out.startsWith("/")) {
    out = out.startsWith("./") ? out.slice(2) : out.slice(1);
  }
  return out.replace(/\/+/g, "/");
}

// Segment-by-segment linear glob matcher supporting `*` (within segment) and `**` (zero or more segments).
export function matchGlob(pattern, filePath) {
  const pat = normalizeRepoPath(pattern);
  const path = normalizeRepoPath(filePath);
  if (!pat || !path) return false;
  if (pat === path) return true;

  const pSegs = pat.split("/");
  const fSegs = path.split("/");

  function matchSegment(pSeg, fSeg) {
    if (pSeg === "*") return true;
    if (!pSeg.includes("*")) return pSeg === fSeg;
    const parts = pSeg.split("*");
    let pos = 0;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (!part) continue;
      if (i === 0) {
        if (!fSeg.startsWith(part)) return false;
        pos = part.length;
      } else if (i === parts.length - 1) {
        if (!fSeg.endsWith(part) || fSeg.length - part.length < pos) return false;
        pos = fSeg.length;
      } else {
        const idx = fSeg.indexOf(part, pos);
        if (idx === -1) return false;
        pos = idx + part.length;
      }
    }
    return true;
  }

  const memo = new Map();
  function dp(pi, fi) {
    const key = `${pi}:${fi}`;
    if (memo.has(key)) return memo.get(key);
    let result = false;
    if (pi === pSegs.length && fi === fSegs.length) {
      result = true;
    } else if (pi < pSegs.length && pSegs[pi] === "**") {
      result = dp(pi + 1, fi) || (fi < fSegs.length && dp(pi, fi + 1));
    } else if (pi < pSegs.length && fi < fSegs.length && matchSegment(pSegs[pi], fSegs[fi])) {
      result = dp(pi + 1, fi + 1);
    }
    memo.set(key, result);
    return result;
  }

  return dp(0, 0);
}

/**
 * Evaluate changed files against a validated levi.v1 manifest.
 * Accepts either string[] paths or Array<{ path: string, mode?: string }>.
 * In `upstream` mode, returns status "not_applicable".
 * In `custom_fork` mode, files must match `customization.seams` or `customization.core_patches`,
 * symlinks (120000) and submodules (160000) are blocked, and `.github/` / `.git/` are always blocked.
 */
export function evaluateSeamGuard(manifest, changedFiles) {
  const dedup = new Map();
  for (const item of changedFiles ?? []) {
    const rawPath = typeof item === "string" ? item : item?.path;
    const mode = typeof item === "object" && item ? String(item.mode ?? "") : "";
    const norm = normalizeRepoPath(rawPath);
    if (!norm) continue;
    const prev = dedup.get(norm);
    // Preserve symlink/submodule mode if seen on either side of a rename/change.
    if (!prev || mode === "120000" || mode === "160000") {
      dedup.set(norm, { path: norm, mode });
    }
  }
  const entries = [...dedup.values()];

  if (manifest.mode !== "custom_fork") {
    return {
      status: "not_applicable",
      mode: manifest.mode,
      checked_files: entries.length,
      seam_files: [],
      core_patch_files: [],
      manifest_modified: entries.some((e) => e.path.toLowerCase() === "levi.json"),
      violations: [],
    };
  }

  const seams = manifest.customization?.seams ?? [];
  const corePatches = manifest.customization?.core_patches ?? [];
  const guide = normalizeRepoPath(manifest.customization?.guide ?? "CUSTOMIZE.md");

  const seamFiles = [];
  const corePatchFiles = [];
  const violations = [];
  let manifestModified = false;

  for (const { path: file, mode } of entries) {
    if (mode === "120000" || mode === "160000") {
      violations.push({
        kind: "seam_violation",
        file,
        line: 1,
        message: `${mode === "120000" ? "Symlinks" : "Git submodules"} are forbidden in custom_fork PRs ("${file}").`,
        repro_cmd: "npx levi-verify --seam-only",
        fix_hint: "Replace the symlink/submodule with regular files inside a declared seam.",
      });
      continue;
    }

    if (PROTECTED_PREFIX.test(file)) {
      violations.push({
        kind: "seam_violation",
        file,
        line: 1,
        message: "Files under .github/ or .git/ cannot be modified in a customization PR.",
        repro_cmd: "npx levi-verify --seam-only",
        fix_hint: "Revert .github/ changes; keep customization edits inside declared seams.",
      });
      continue;
    }

    if (file.toLowerCase() === "levi.json") {
      // Track manifest modifications explicitly so Stage 1 validates HEAD levi.json
      // and Stage 2 escalates sensitive manifest changes to NEEDS_HUMAN.
      manifestModified = true;
      seamFiles.push(file);
      continue;
    }

    if (file === "CUSTOMIZE.md" || file === guide) {
      seamFiles.push(file);
      continue;
    }

    if (seams.some((seam) => matchGlob(seam.path, file))) {
      seamFiles.push(file);
      continue;
    }

    if (corePatches.some((pat) => matchGlob(pat, file))) {
      corePatchFiles.push(file);
      continue;
    }

    const seamHint =
      seams.length > 0
        ? `Move this change into a declared seam (${seams.map((s) => s.path).join(", ")}), propose an upstream hook on ${manifest.upstream?.repo ?? "upstream"}, or explicitly add "${file}" to customization.core_patches in levi.json.`
        : `Declare customization.seams in levi.json or add "${file}" to customization.core_patches.`;

    violations.push({
      kind: "seam_violation",
      file,
      line: 1,
      message: `Edited core file "${file}" outside declared customization.seams.`,
      repro_cmd: "npx levi-verify --seam-only",
      fix_hint: seamHint,
    });
  }

  return {
    status: violations.length === 0 ? "passed" : "failed",
    mode: manifest.mode,
    checked_files: entries.length,
    seam_files: seamFiles,
    core_patch_files: corePatchFiles,
    manifest_modified: manifestModified,
    violations,
  };
}
