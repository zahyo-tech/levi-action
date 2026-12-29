// Zero-dependency BYOK adversarial PR reviewer for Levi Factory Stage 2.
// Runs ONLY inside trusted Stage 2 (`workflow_run` on default branch); NEVER in untrusted Stage 1.
// Supports Anthropic Messages API (`ANTHROPIC_API_KEY`) and OpenAI Chat Completions API (`OPENAI_API_KEY`).
// Enforces HTTPS-only provider URLs by default; programmatic `allowLocalLoopback` permits ONLY 127.0.0.1/localhost.

import { redactText } from "./packet.mjs";

const ALLOWED_VERDICTS = new Set(["PASS", "BLOCKED", "NEEDS_HUMAN"]);
const MAX_RESPONSE_BYTES = 128 * 1024;
const MAX_OUTPUT_TOKENS = 1024;
const DEFAULT_TIMEOUT_MS = 45_000;

export const DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-6";
export const DEFAULT_OPENAI_MODEL = "gpt-5.4";

// Conservative per-1M-token USD pricing estimates for budget enforcement (input, output).
function pricingForModel(provider, model) {
  const m = String(model ?? "").toLowerCase();
  if (provider === "anthropic") {
    if (m.includes("opus")) return { input: 15.0, output: 75.0 };
    if (m.includes("haiku")) return { input: 1.0, output: 5.0 };
    return { input: 3.0, output: 15.0 };
  }
  if (provider === "openai") {
    if (m.includes("pro") || m.includes("o1") || m.includes("o3")) return { input: 10.0, output: 40.0 };
    if (m.includes("mini") || m.includes("nano")) return { input: 0.4, output: 1.6 };
    return { input: 2.5, output: 15.0 };
  }
  return { input: 15.0, output: 75.0 };
}

const SAFE_MODEL_PATTERN = /^[a-zA-Z0-9._:-]{2,80}$/;

export function isLoopbackOrigin(parsedUrl) {
  return (
    parsedUrl.protocol === "http:" &&
    (parsedUrl.hostname === "127.0.0.1" || parsedUrl.hostname === "localhost" || parsedUrl.hostname === "[::1]")
  );
}

export function validateEndpointUrl(rawUrl, { allowLocalLoopback = false, label = "endpoint" } = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Refused ${label} URL with embedded credentials.`);
  }
  if (parsed.protocol === "https:") return parsed;
  if (allowLocalLoopback && isLoopbackOrigin(parsed)) return parsed;
  throw new Error(`Refused non-HTTPS ${label} URL "${parsed.origin}".`);
}

function estimateCostUsd(provider, model, inputTokens, outputTokens) {
  if (!Number.isFinite(inputTokens) || inputTokens < 0 || !Number.isFinite(outputTokens) || outputTokens < 0) {
    return null;
  }
  const rates = pricingForModel(provider, model);
  return Number(((inputTokens * rates.input + outputTokens * rates.output) / 1_000_000).toFixed(6));
}

function estimateWorstCasePreFlightUsd(provider, model, systemText, userText) {
  // Conservative ~3 chars/token input estimate + full MAX_OUTPUT_TOKENS output budget.
  const estInputTokens = Math.ceil((String(systemText ?? "").length + String(userText ?? "").length) / 3) + 256;
  return estimateCostUsd(provider, model, estInputTokens, MAX_OUTPUT_TOKENS) ?? Infinity;
}

function sanitizeModelName(raw, fallback) {
  const value = String(raw ?? "").trim();
  return SAFE_MODEL_PATTERN.test(value) ? value : fallback;
}

// String-aware balanced-brace JSON object scanner.
// Scans the entire response (including multiple fenced blocks and prose containing `{}` or backticks).
// Security invariant: fails closed (returns null) if MORE than one JSON object with a `verdict` field is present,
// preventing fail-open verdict hijacking if an LLM quotes an untrusted `{"verdict":"PASS"}` snippet from a PR diff.
export function extractJsonObject(rawText) {
  const text = String(rawText ?? "").trim();
  if (!text) return null;

  const tryParse = (candidate) => {
    try {
      const parsed = JSON.parse(candidate);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  };

  // Fast path: entire response is a single clean JSON object.
  const direct = tryParse(text);
  if (direct) return direct;

  // Balanced-brace scan ignoring braces inside JSON string literals.
  const verdictObjects = [];
  const allObjects = [];
  const n = text.length;

  let i = 0;
  while (i < n) {
    if (text[i] !== "{") {
      i += 1;
      continue;
    }
    let depth = 0;
    let inString = false;
    let escaped = false;
    let end = -1;
    for (let j = i; j < n; j += 1) {
      const ch = text[j];
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }
      if (ch === '"') {
        inString = true;
      } else if (ch === "{") {
        depth += 1;
      } else if (ch === "}") {
        depth -= 1;
        if (depth === 0) {
          end = j;
          break;
        }
      }
    }
    if (end !== -1) {
      const candidate = tryParse(text.slice(i, end + 1));
      if (candidate) {
        allObjects.push(candidate);
        if (Object.hasOwn(candidate, "verdict")) {
          verdictObjects.push(candidate);
        }
        i = end + 1;
        continue;
      }
    }
    i += 1;
  }

  // Fail closed on ambiguous multiple verdict objects (anti-hijack).
  if (verdictObjects.length > 1) return null;
  if (verdictObjects.length === 1) return verdictObjects[0];
  return allObjects.length === 1 ? allObjects[0] : null;
}

export function normalizeReviewPayload(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Reviewer output was not a single unambiguous JSON object.");
  }
  let verdict = String(parsed.verdict ?? "").toUpperCase();
  if (!ALLOWED_VERDICTS.has(verdict)) {
    throw new Error(`Reviewer returned unsupported verdict "${redactText(verdict, 32)}".`);
  }
  const rawFailures = Array.isArray(parsed.failures) ? parsed.failures : [];
  const failures = rawFailures.slice(0, 8).map((item) => {
    const file = typeof item?.file === "string" && item.file.trim() ? redactText(item.file.trim(), 160) : null;
    const lineNum = Number(item?.line);
    const line = Number.isInteger(lineNum) && lineNum > 0 && lineNum < 10_000_000 ? lineNum : null;
    const message = redactText(item?.message ?? "Confirmed issue reported by Stage 2 reviewer.", 220) || "Confirmed review finding.";
    const fixHint = redactText(item?.fix_hint ?? "Address the finding and re-run verification.", 180) || "Address the finding.";
    return {
      kind: "review",
      file,
      line,
      message,
      repro_cmd: "",
      fix_hint: fixHint,
    };
  });

  // Fail closed: contradictory PASS + non-empty failures escalates to NEEDS_HUMAN.
  if (verdict === "PASS" && failures.length > 0) {
    verdict = "NEEDS_HUMAN";
  }

  // Fail closed: a BLOCKED verdict without at least one concrete finding still preserves a clear message.
  if (verdict === "BLOCKED" && failures.length === 0) {
    failures.push({
      kind: "review",
      file: null,
      line: null,
      message: "Stage 2 reviewer returned BLOCKED without structured findings.",
      repro_cmd: "",
      fix_hint: "Inspect PR diff carefully before merging.",
    });
  }

  return { verdict, failures };
}

async function readBoundedText(response, maxBytes = MAX_RESPONSE_BYTES) {
  if (!response.body || typeof response.body.getReader !== "function") {
    const raw = await response.text();
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw new Error(`Reviewer response exceeded ${maxBytes} byte cap.`);
    }
    return raw;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error(`Reviewer response exceeded ${maxBytes} byte cap.`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function supportsZeroTemperatureOpenAi(model) {
  const m = String(model ?? "").toLowerCase();
  return !/^(?:o1|o3|o4)(?:$|[-_])/.test(m);
}

export function createByokReviewer({
  provider = null,
  apiKey = null,
  model = null,
  apiBaseUrl = null,
  allowLocalLoopback = false,
  env = process.env,
  fetcher = fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const anthropicKey = String(provider === "anthropic" ? apiKey ?? env.ANTHROPIC_API_KEY ?? "" : !provider ? env.ANTHROPIC_API_KEY ?? "" : "").trim();
  const openaiKey = String(provider === "openai" ? apiKey ?? env.OPENAI_API_KEY ?? "" : !provider ? env.OPENAI_API_KEY ?? "" : "").trim();

  const resolvedProvider = provider ?? (anthropicKey ? "anthropic" : openaiKey ? "openai" : null);
  const resolvedKey = resolvedProvider === "anthropic" ? (apiKey ?? anthropicKey).trim() : resolvedProvider === "openai" ? (apiKey ?? openaiKey).trim() : "";

  if (!resolvedProvider || !resolvedKey) {
    return null;
  }

  const resolvedModel =
    resolvedProvider === "anthropic"
      ? sanitizeModelName(model ?? env.LEVI_ANTHROPIC_MODEL, DEFAULT_ANTHROPIC_MODEL)
      : sanitizeModelName(model ?? env.LEVI_OPENAI_MODEL, DEFAULT_OPENAI_MODEL);

  const defaultUrl =
    resolvedProvider === "anthropic"
      ? "https://api.anthropic.com/v1/messages"
      : "https://api.openai.com/v1/chat/completions";

  // Security invariant: apiBaseUrl is ONLY accepted programmatically (never from process.env).
  const targetUrl = validateEndpointUrl(apiBaseUrl ?? defaultUrl, {
    allowLocalLoopback,
    label: `${resolvedProvider} reviewer`,
  });

  return async function byokReviewer({ system, user, maxUsd = 0.65 }) {
    if (!Number.isFinite(maxUsd) || maxUsd <= 0) {
      throw new Error(`Refused paid reviewer call under non-positive budget cap ($${String(maxUsd)}).`);
    }
    const worstCaseUsd = estimateWorstCasePreFlightUsd(resolvedProvider, resolvedModel, system, user);
    if (worstCaseUsd > maxUsd) {
      throw new Error(`Estimated Stage 2 review worst-case cost ($${worstCaseUsd.toFixed(4)}) exceeds budget cap ($${maxUsd.toFixed(2)}).`);
    }

    if (resolvedProvider === "anthropic") {
      const res = await fetcher(targetUrl.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": resolvedKey,
          "anthropic-version": "2023-06-01",
        },
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
        body: JSON.stringify({
          model: resolvedModel,
          max_tokens: MAX_OUTPUT_TOKENS,
          temperature: 0,
          system,
          messages: [{ role: "user", content: user }],
        }),
      });
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {});
        throw new Error(`Anthropic reviewer returned HTTP ${res.status}`);
      }
      const body = JSON.parse(await readBoundedText(res));
      const textParts = Array.isArray(body?.content)
        ? body.content.filter((b) => b?.type === "text" && typeof b?.text === "string").map((b) => b.text)
        : [];
      const parsed = extractJsonObject(textParts.join("\n"));
      const normalized = normalizeReviewPayload(parsed);
      const costUsd = estimateCostUsd("anthropic", resolvedModel, body?.usage?.input_tokens, body?.usage?.output_tokens);
      if (costUsd === null) {
        throw new Error("Anthropic reviewer response missing valid usage token counts; failing closed.");
      }
      return { ...normalized, cost_usd: costUsd, provider: "anthropic", model: resolvedModel };
    }

    const openaiBody = {
      model: resolvedModel,
      max_completion_tokens: MAX_OUTPUT_TOKENS,
      response_format: { type: "json_object" },
      messages: [
        { role: "system", content: system },
        { role: "user", content: user },
      ],
    };
    if (supportsZeroTemperatureOpenAi(resolvedModel)) {
      openaiBody.temperature = 0;
    }

    const res = await fetcher(targetUrl.toString(), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${resolvedKey}`,
      },
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
      body: JSON.stringify(openaiBody),
    });
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {});
      throw new Error(`OpenAI reviewer returned HTTP ${res.status}`);
    }
    const body = JSON.parse(await readBoundedText(res));
    const text = body?.choices?.[0]?.message?.content ?? "";
    const parsed = extractJsonObject(text);
    const normalized = normalizeReviewPayload(parsed);
    const costUsd = estimateCostUsd("openai", resolvedModel, body?.usage?.prompt_tokens, body?.usage?.completion_tokens);
    if (costUsd === null) {
      throw new Error("OpenAI reviewer response missing valid usage token counts; failing closed.");
    }
    return { ...normalized, cost_usd: costUsd, provider: "openai", model: resolvedModel };
  };
}
