// Structured Agent Failure Packet (`levi.packet.v1`) builder, secret redactor, and safe Markdown renderer.
// Designed for extraordinary AX: compact (<500 tokens typical), secret-redacted, HTML/Markdown-injection-safe,
// and paired with a strict parser for the trailing packet comment.

const ALLOWED_VERDICTS = new Set(["PASS", "BLOCKED", "NEEDS_HUMAN"]);
const ALLOWED_MODES = new Set(["upstream", "custom_fork"]);
const ALLOWED_SEAM_STATUS = new Set(["passed", "failed", "not_applicable"]);
const ALLOWED_STAGES = new Set(["stage1", "stage2", "sync", "maintain"]);

// Linear-time secret patterns (no nested backtracking).
const SECRET_PATTERNS = [
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\blevi_[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s"']+/gi,
  /((?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|https?):\/\/[^:\s/@]+:)[^@\s/]+(@)/gi,
  /(x-access-token:)[^@\s/]+(@)/gi,
];

function stripPemBlocksLinear(text) {
  let out = text;
  let searchFrom = 0;
  while (true) {
    const start = out.indexOf("-----BEGIN ", searchFrom);
    if (start === -1) break;
    const headerEnd = out.indexOf("-----", start + 11);
    if (headerEnd === -1) break;
    const header = out.slice(start, headerEnd + 5);
    if (!header.includes("PRIVATE KEY")) {
      searchFrom = headerEnd + 5;
      continue;
    }
    const endMarker = out.indexOf("-----END ", headerEnd + 5);
    if (endMarker === -1) {
      // Unterminated / truncated private key: redact everything from BEGIN onward.
      out = `${out.slice(0, start)}[REDACTED_KEY]`;
      break;
    }
    const endLineEnd = out.indexOf("-----", endMarker + 9);
    const sliceEnd = endLineEnd === -1 ? out.length : endLineEnd + 5;
    out = `${out.slice(0, start)}[REDACTED_KEY]${out.slice(sliceEnd)}`;
    searchFrom = start + "[REDACTED_KEY]".length;
  }
  return out;
}

export function redactText(input, maxChars = 400, { keepTail = false } = {}) {
  let out = String(input ?? "");
  // Bound raw input before regex scanning so multi-MB logs stay strictly O(1).
  const scanCap = Math.max(maxChars * 4, 32_768);
  if (out.length > scanCap) {
    out = keepTail ? out.slice(-scanCap) : out.slice(0, scanCap);
  }
  // Strip ANSI escape codes & Unicode bidi/control characters.
  // eslint-disable-next-line no-control-regex
  out = out.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "");
  out = stripPemBlocksLinear(out);
  for (const pat of SECRET_PATTERNS) {
    out = out.replace(pat, (...args) => {
      // Preserve structural prefix/suffix capture groups (e.g., Authorization: Bearer [REDACTED]).
      if (typeof args[1] === "string" && typeof args[2] === "string") return `${args[1]}[REDACTED]${args[2]}`;
      if (typeof args[1] === "string") return `${args[1]}[REDACTED]`;
      return "[REDACTED]";
    });
  }
  out = out.trim();
  if (out.length > maxChars) {
    return keepTail ? `…${out.slice(-(maxChars - 1))}` : `${out.slice(0, maxChars - 1)}…`;
  }
  return out;
}

export function sanitizeMarkdownInline(input, maxChars = 240) {
  return redactText(input, maxChars)
    .replace(/\r?\n+/g, " ")
    .replaceAll("<!--", "\\<\\!--")
    .replaceAll("-->", "--\\>")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("`", "'")
    .replaceAll("[", "\\[")
    .replaceAll("]", "\\]");
}

// Extracts structured file:line diagnostics from common JS/TS/Playwright/ESLint/Oxlint outputs.
// Keeps the tail of long logs so trailing test/build failures are never truncated away.
export function extractFailureDiagnostics(output, stepName, fallbackCmd) {
  const clean = redactText(output, 16_000, { keepTail: true });
  const lines = clean.split(/\r?\n/);
  const items = [];
  const seen = new Set();

  const patterns = [
    /^([^\s:(][^(:\s]+\.(?:ts|tsx|js|jsx|mjs|cjs))\((\d+),\d+\):\s*error\s+(TS\d+:\s*.+)$/,
    /^([^\s:][^:\s]+\.(?:ts|tsx|js|jsx|mjs|cjs)):(\d+)(?::\d+)?\s*(?:-|\s)\s*(.+)$/,
    /^(?:✖|FAIL|AssertionError\b.*)$/,
  ];
  // Capture `node --test` headers (`test at scripts/foo.mjs:8:1`) and relative stack frames (`at ... (scripts/foo.mjs:13:12)`).
  const testAtPattern = /^test at\s+([^\s:][^:\s]+\.(?:ts|tsx|js|jsx|mjs|cjs)):(\d+)(?::\d+)?$/;
  const stackLocPattern = /\((?:file:\/\/\/(?:[^)\s/]+\/)*)?([a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)*\.(?:ts|tsx|js|jsx|mjs|cjs)):(\d+):\d+\)/;

  let contextFile = null;
  let contextLine = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx].trim();
    if (!line) continue;
    const testAt = testAtPattern.exec(line);
    if (testAt) {
      contextFile = testAt[1];
      contextLine = Number(testAt[2]);
      continue;
    }
    for (let pIdx = 0; pIdx < patterns.length; pIdx += 1) {
      const m = patterns[pIdx].exec(line);
      if (!m) continue;
      let file = pIdx < 2 ? m[1] : contextFile;
      let lineNo = pIdx < 2 ? Number(m[2]) : contextLine;
      // Look ahead 1-3 lines for a more exact stack-frame location after AssertionError/FAIL.
      if (pIdx === 2) {
        for (let look = idx + 1; look <= Math.min(idx + 3, lines.length - 1); look += 1) {
          const stackMatch = stackLocPattern.exec(lines[look]);
          if (stackMatch && !stackMatch[1].startsWith("node:")) {
            const candidate = stackMatch[1];
            // Prefer repo-relative path segment matching contextFile if present, otherwise keep last 2-3 segments.
            if (contextFile && candidate.endsWith(contextFile)) {
              file = contextFile;
            } else if (!file) {
              file = candidate;
            }
            lineNo = Number(stackMatch[2]);
            break;
          }
        }
      }
      const message = redactText(pIdx < 2 ? m[3] : line, 180);
      const key = `${file ?? ""}:${lineNo ?? ""}:${message.slice(0, 60)}`;
      if (seen.has(key)) break;
      seen.add(key);
      items.push({
        kind: stepName,
        file,
        line: Number.isFinite(lineNo) ? lineNo : null,
        message,
        repro_cmd: fallbackCmd,
        fix_hint: file
          ? `Inspect ${file}${lineNo ? `:${lineNo}` : ""} and rerun ${fallbackCmd}.`
          : `Rerun ${fallbackCmd} locally and fix the failing assertion.`,
      });
      break;
    }
    if (items.length >= 6) break;
  }

  if (items.length === 0) {
    const tail = lines.filter((l) => l.trim()).slice(-6).join(" | ");
    items.push({
      kind: stepName,
      file: null,
      line: null,
      message: redactText(tail || `Step "${stepName}" failed.`, 220),
      repro_cmd: fallbackCmd,
      fix_hint: `Run ${fallbackCmd} locally to reproduce and fix.`,
    });
  }

  return items;
}

export function buildAgentPacket({
  repo,
  pr = null,
  headSha,
  mode = "upstream",
  stage = "stage1",
  verdict,
  failedStage = null,
  costUsd = 0,
  steps = [],
  seamGuard = null,
  failures = [],
  nextAction = null,
}) {
  const safeVerdict = ALLOWED_VERDICTS.has(verdict) ? verdict : "BLOCKED";
  const safeMode = ALLOWED_MODES.has(mode) ? mode : "upstream";
  const safeStage = ALLOWED_STAGES.has(stage) ? stage : "stage1";
  const rawSeamStatus = seamGuard?.status ?? "not_applicable";
  const safeSeamStatus = ALLOWED_SEAM_STATUS.has(rawSeamStatus) ? rawSeamStatus : "not_applicable";
  const safeCost = Number.isFinite(Number(costUsd)) && Number(costUsd) >= 0 ? Math.round(Number(costUsd) * 1e6) / 1e6 : 0;

  const boundedFailures = (Array.isArray(failures) ? failures : []).slice(0, 8).map((f) => ({
    kind: redactText(f?.kind ?? failedStage ?? "verify", 40),
    file: f?.file ? redactText(f.file, 160) : null,
    line: Number.isInteger(f?.line) && f.line > 0 ? f.line : null,
    message: redactText(f?.message ?? "", 200),
    repro_cmd: redactText(f?.repro_cmd ?? "", 140),
    fix_hint: redactText(f?.fix_hint ?? "", 220),
  }));

  const resolvedNext =
    nextAction ??
    (safeVerdict === "PASS"
      ? {
          kind: "ready_to_merge",
          why: "All verification steps and seam checks passed.",
        }
      : safeVerdict === "NEEDS_HUMAN"
        ? {
            kind: "await_human_review",
            why: "This PR touches sensitive paths, was truncated, or requires human sign-off.",
          }
        : {
            kind: "fix_and_push",
            why: boundedFailures[0]?.fix_hint || `Fix failed stage "${failedStage}" and push a new commit.`,
          });

  return {
    schema: "levi.packet.v1",
    stage: safeStage,
    repo: redactText(String(repo ?? "").toLowerCase(), 140),
    pr: Number.isInteger(pr) && pr > 0 ? pr : null,
    head_sha: redactText(String(headSha ?? "").toLowerCase(), 40),
    mode: safeMode,
    verdict: safeVerdict,
    failed_stage: failedStage ? redactText(failedStage, 48) : null,
    cost_usd: safeCost,
    steps: (Array.isArray(steps) ? steps : []).slice(0, 12).map((s) => ({
      name: redactText(s?.name ?? "step", 64),
      status: ["passed", "failed", "skipped"].includes(s?.status) ? s.status : "failed",
      duration_ms: Math.max(0, Math.round(Number(s?.duration_ms || 0))),
    })),
    seam_status: safeSeamStatus,
    failures: boundedFailures,
    next_action: {
      kind: redactText(resolvedNext.kind, 48),
      why: redactText(resolvedNext.why, 240),
    },
  };
}

export function renderPacketMarkdown(packet) {
  const icon = packet.verdict === "PASS" ? "PASS" : packet.verdict === "NEEDS_HUMAN" ? "NEEDS HUMAN" : "BLOCKED";
  const lines = [
    `### Levi Factory Gate (${sanitizeMarkdownInline(packet.stage ?? "stage1", 20)}): **${icon}**`,
    `- **Repo:** \`${sanitizeMarkdownInline(packet.repo, 140)}\` (${sanitizeMarkdownInline(packet.mode, 20)}) · **Head:** \`${sanitizeMarkdownInline(String(packet.head_sha ?? "").slice(0, 12), 12)}\`${packet.pr ? ` · **PR:** #${packet.pr}` : ""}`,
    `- **Seam Guard:** \`${sanitizeMarkdownInline(packet.seam_status, 20)}\` · **Cost:** \`$${Number(packet.cost_usd || 0).toFixed(4)}\``,
    "",
  ];

  if (Array.isArray(packet.steps) && packet.steps.length > 0) {
    lines.push("| Step | Status | Duration |", "|---|---|---:|");
    for (const step of packet.steps) {
      lines.push(`| \`${sanitizeMarkdownInline(step.name, 64)}\` | ${sanitizeMarkdownInline(step.status, 16)} | ${(Number(step.duration_ms || 0) / 1000).toFixed(1)}s |`);
    }
    lines.push("");
  }

  if (Array.isArray(packet.failures) && packet.failures.length > 0) {
    lines.push("#### Actionable Failures");
    for (const f of packet.failures) {
      const loc = f.file ? `\`${sanitizeMarkdownInline(f.file, 160)}${f.line ? `:${f.line}` : ""}\` — ` : "";
      lines.push(`- **${sanitizeMarkdownInline(f.kind, 40)}:** ${loc}${sanitizeMarkdownInline(f.message, 220)}`);
      if (f.repro_cmd) lines.push(`  - Repro: \`${sanitizeMarkdownInline(f.repro_cmd, 140)}\``);
      if (f.fix_hint) lines.push(`  - Fix: ${sanitizeMarkdownInline(f.fix_hint, 220)}`);
    }
    lines.push("");
  }

  lines.push(`**Next action (\`${sanitizeMarkdownInline(packet.next_action?.kind ?? "", 48)}\`):** ${sanitizeMarkdownInline(packet.next_action?.why ?? "", 240)}`);
  lines.push("");
  // Escape `--`, `<`, `>` so untrusted strings can NEVER close the HTML comment or inject tags.
  const safeJson = JSON.stringify(packet)
    .replaceAll("--", "\\u002d\\u002d")
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e");
  lines.push(`<!-- levi:packet:v1 ${safeJson} -->`);
  return lines.join("\n");
}

// Strict parser that ONLY accepts the final standalone `<!-- levi:packet:v1 ... -->` line,
// preventing any spoofed comment inside untrusted log text above from hijacking the verdict.
export function extractPacketFromMarkdown(markdown) {
  const lines = String(markdown ?? "").trimEnd().split(/\r?\n/);
  const lastLine = lines[lines.length - 1] ?? "";
  const match = /^<!-- levi:packet:v1 (\{[\s\S]+\}) -->$/.exec(lastLine);
  if (!match) return null;
  try {
    const parsed = JSON.parse(match[1]);
    return parsed?.schema === "levi.packet.v1" ? parsed : null;
  } catch {
    return null;
  }
}
