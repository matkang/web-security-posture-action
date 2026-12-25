// Web Security Posture — core logic (no side effects; fully unit-testable).
"use strict";

export const ACTION_VERSION = "1.0.0";
export const COMMENT_MARKER = "<!-- web-security-posture-action -->";
export const DEFAULT_API_URL = "https://web-security-audit-api.minjae-nova.workers.dev";

export const LINKS = {
  tool: "https://saas-audit-tools.minjae-nova.workers.dev",
  rapidProfile: "https://rapidapi.com/user/minjaenova",
  api: "https://web-security-audit-api.minjae-nova.workers.dev",
  repo: "https://github.com/matkang/web-security-posture-action",
};

// Best to worst. The API itself emits A+, A, B, C, D, F; +/- variants are accepted for min-grade.
export const GRADE_ORDER = ["A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "D-", "F"];

export class InputError extends Error {}
export class AuditError extends Error {
  constructor(message, info = {}) {
    super(message);
    this.info = info;
  }
}

/** Read a GitHub Actions input the way @actions/core does (INPUT_<NAME>, spaces -> _). */
export function getInput(env, name, fallback = "") {
  const key = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const v = env[key] ?? env[key.replace(/-/g, "_")];
  if (v === undefined || v === null || String(v).trim() === "") return fallback;
  return String(v).trim();
}

export function parseBoolean(value, name, fallback) {
  if (value === undefined || value === null || String(value).trim() === "") return fallback;
  const v = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new InputError(`Input "${name}" must be true or false (got "${value}").`);
}

export function parseScore(value, name, fallback = 0) {
  if (value === undefined || value === null || String(value).trim() === "") return fallback;
  const n = Number(String(value).trim());
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new InputError(`Input "${name}" must be a number between 0 and 100 (got "${value}").`);
  }
  return n;
}

export function parseGrade(value, name = "min-grade") {
  if (value === undefined || value === null || String(value).trim() === "") return "";
  const g = String(value).trim().toUpperCase().replace(/\s+/g, "");
  if (!GRADE_ORDER.includes(g)) {
    throw new InputError(`Input "${name}" must be one of ${GRADE_ORDER.join(", ")} (got "${value}").`);
  }
  return g;
}

/** Rank: lower is better. Unknown grades rank worst. */
export function gradeRank(grade) {
  const i = GRADE_ORDER.indexOf(String(grade ?? "").trim().toUpperCase());
  return i === -1 ? GRADE_ORDER.length : i;
}

/** true when `grade` is equal to or better than `minGrade`. */
export function gradeMeets(grade, minGrade) {
  if (!minGrade) return true;
  return gradeRank(grade) <= gradeRank(minGrade);
}

/**
 * Normalize user input to a bare lowercase hostname.
 * Accepts "stripe.com", "https://example.com/path?x=1", "WWW.Stripe.com.", "https://example.com:443".
 */
export function normalizeDomain(raw) {
  let v = String(raw ?? "").trim();
  if (!v) throw new InputError('Input "domain" is required (for example: stripe.com).');
  v = v.replace(/^<|>$/g, "").replace(/^["']|["']$/g, "");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v) && !/^https?:\/\//i.test(v)) {
    throw new InputError(`Input "domain" must be an http(s) URL or bare domain (got "${raw}").`);
  }
  if (!/^https?:\/\//i.test(v)) v = "https://" + v.replace(/^\/\//, "");
  let u;
  try {
    u = new URL(v);
  } catch {
    throw new InputError(`Input "domain" is not a valid domain or URL: "${raw}".`);
  }
  const host = u.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host || !/^[a-z0-9.-]+$/.test(host) || !host.includes(".") || host.startsWith(".") || host.startsWith("-") || host.includes("..")) {
    throw new InputError(`Input "domain" is not a valid public domain: "${raw}".`);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
    throw new InputError(`Input "domain" must be a domain name, not an IP address: "${raw}".`);
  }
  if (host === "localhost" || /\.(localhost|local|internal|lan|home|arpa)$/.test(host)) {
    throw new InputError(`Input "domain" must be a public domain name, not an internal host: "${raw}".`);
  }
  const labels = host.split(".");
  if (labels.some((l) => !l || l.length > 63 || l.startsWith("-") || l.endsWith("-")) || host.length > 253) {
    throw new InputError(`Input "domain" is not a valid public domain: "${raw}".`);
  }
  return host;
}

export function normalizeApiUrl(raw) {
  const v = String(raw ?? "").trim() || DEFAULT_API_URL;
  let u;
  try {
    u = new URL(v);
  } catch {
    throw new InputError(`Input "api-url" is not a valid URL: "${raw}".`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new InputError(`Input "api-url" must be an http(s) URL (got "${raw}").`);
  }
  return (u.origin + u.pathname).replace(/\/+$/, "");
}

export function readConfig(env) {
  return {
    domain: normalizeDomain(getInput(env, "domain")),
    minScore: parseScore(getInput(env, "min-score"), "min-score", 0),
    minGrade: parseGrade(getInput(env, "min-grade"), "min-grade"),
    failOnCritical: parseBoolean(getInput(env, "fail-on-critical"), "fail-on-critical", false),
    commentPr: parseBoolean(getInput(env, "comment-pr"), "comment-pr", false),
    githubToken: getInput(env, "github-token", ""),
    apiUrl: normalizeApiUrl(getInput(env, "api-url", DEFAULT_API_URL)),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function retryDelayMs(res, attempt) {
  const ra = res && res.headers && typeof res.headers.get === "function" ? Number(res.headers.get("retry-after")) : NaN;
  if (Number.isFinite(ra) && ra > 0) return Math.min(ra * 1000, 15000);
  return Math.min(1500 * 2 ** attempt, 8000);
}

function safeUrl(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch {
    return String(url);
  }
}

// API error codes that describe the target domain itself: retrying cannot help.
const DEFINITIVE_CODES = new Set([
  "domain_not_found", "invalid_domain", "missing_domain", "ssrf_blocked", "blocked_domain", "unsupported_domain", "invalid_input",
]);

/**
 * GET JSON with timeout + retry on network errors, 429, 5xx and transient edge 404s.
 * A 404 whose JSON body carries a definitive API error code (e.g. domain_not_found) is not retried.
 */
export async function fetchJson(url, { headers = {}, fetchFn = fetch, timeoutMs = 60000, retries = 3, sleepFn = sleep, onRetry = () => {} } = {}) {
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let res;
    try {
      res = await fetchFn(url, {
        method: "GET",
        headers: { accept: "application/json", "user-agent": `web-security-posture-action/${ACTION_VERSION}`, ...headers },
        signal: ctrl.signal,
        redirect: "follow",
      });
    } catch (err) {
      clearTimeout(timer);
      lastErr = new AuditError(
        `Network error calling ${safeUrl(url)}: ${err && err.name === "AbortError" ? `timed out after ${timeoutMs} ms` : (err && err.message) || err}`,
        { kind: "network" },
      );
      if (attempt < retries) {
        onRetry(lastErr.message, attempt + 1);
        await sleepFn(retryDelayMs(null, attempt));
        continue;
      }
      throw lastErr;
    }
    let text = "";
    try {
      text = await res.text();
    } catch (err) {
      clearTimeout(timer);
      lastErr = new AuditError(`Error reading response from ${safeUrl(url)}: ${(err && err.message) || err}`, { kind: "network" });
      if (attempt < retries) {
        onRetry(lastErr.message, attempt + 1);
        await sleepFn(retryDelayMs(null, attempt));
        continue;
      }
      throw lastErr;
    }
    clearTimeout(timer);
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (res.ok && json && typeof json === "object") return { status: res.status, json, headers: res.headers };
    const errObj = json && typeof json.error === "object" && json.error ? json.error : null;
    const code = errObj && errObj.code ? String(errObj.code) : json && typeof json?.error === "string" ? json.error : "";
    const apiMsg = json && (json.message || (errObj && errObj.message) || (typeof json.error === "string" ? json.error : "") || json.detail);
    const definitive = Boolean(code && DEFINITIVE_CODES.has(code));
    const retryable = !definitive && (res.status === 429 || res.status === 404 || res.status === 408 || res.status >= 500 || (res.ok && !json));
    lastErr = new AuditError(
      `HTTP ${res.status} from ${safeUrl(url)}${apiMsg ? `: ${String(apiMsg).slice(0, 300)}` : json ? "" : " (non-JSON response)"}`,
      {
        kind: res.status === 429 ? "rate_limit" : res.status >= 500 ? "server" : res.status === 404 ? "not_found" : "client",
        status: res.status,
        code,
      },
    );
    if (retryable && attempt < retries) {
      onRetry(lastErr.message, attempt + 1);
      await sleepFn(retryDelayMs(res, attempt));
      continue;
    }
    throw lastErr;
  }
  throw lastErr || new AuditError("Unknown request failure");
}

export async function callAuditApi({ domain, apiUrl = DEFAULT_API_URL, fetchFn = fetch, sleepFn, onRetry, retries = 3 }) {
  const url = `${apiUrl.replace(/\/+$/, "")}/v1/audit/${encodeURIComponent(domain)}`;
  const opts = { fetchFn, onRetry, retries };
  if (sleepFn) opts.sleepFn = sleepFn;
  try {
    const r = await fetchJson(url, opts);
    return r.json;
  } catch (err) {
    if (err && err.info && err.info.kind === "rate_limit") {
      throw new AuditError(`Web security audit API is rate-limited (HTTP 429). Try again later or see ${LINKS.rapidProfile}. ${err.message}`, err.info);
    }
    throw new AuditError(`Web security audit API failed for ${domain}: ${err.message}`, (err && err.info) || {});
  }
}

const num = (v) => {
  const n = Number(v);
  return v === null || v === undefined || v === "" || !Number.isFinite(n) ? null : n;
};

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

/** Validate and normalize the API payload into the fields the action uses. */
export function extractAudit(json) {
  if (!json || typeof json !== "object") throw new AuditError("Web security audit API returned an empty response.");
  if (json.success === false) {
    const m = json.error && (json.error.message || json.error);
    throw new AuditError(`Web security audit API returned an error${m ? `: ${m}` : "."}`);
  }
  const score = num(json.security_score);
  if (score === null) throw new AuditError("Web security audit API response is missing security_score.");
  const findings = Array.isArray(json.findings) ? json.findings.filter((f) => f && typeof f === "object") : [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const s = String(f.severity || "info").toLowerCase();
    counts[SEVERITIES.includes(s) ? s : "info"]++;
  }
  const fs = json.findings_summary && typeof json.findings_summary === "object" ? json.findings_summary : null;
  if (fs) for (const s of SEVERITIES) if (num(fs[s]) !== null) counts[s] = num(fs[s]);
  const sorted = [...findings].sort(
    (a, b) => SEVERITIES.indexOf(String(a.severity || "info").toLowerCase()) - SEVERITIES.indexOf(String(b.severity || "info").toLowerCase()),
  );
  return {
    domain: json.domain || "",
    score,
    grade: String(json.grade || "").toUpperCase(),
    headersScore: num(json.headers_score),
    headersGrade: json.headers_grade || "",
    counts,
    findingsCount: findings.length || (fs ? SEVERITIES.reduce((a, s) => a + counts[s], 0) : 0),
    findings: sorted,
    raw: json,
  };
}

export function evaluateGates(cfg, audit) {
  const checks = [];
  checks.push({
    name: "Minimum score",
    enforced: cfg.minScore > 0,
    requirement: cfg.minScore > 0 ? `score >= ${cfg.minScore}` : "disabled (min-score 0)",
    actual: String(audit.score),
    ok: !(cfg.minScore > 0) || audit.score >= cfg.minScore,
    failure: `security score ${audit.score} is below min-score ${cfg.minScore}`,
  });
  checks.push({
    name: "Minimum grade",
    enforced: Boolean(cfg.minGrade),
    requirement: cfg.minGrade ? `grade ${cfg.minGrade} or better` : "disabled (no min-grade)",
    actual: audit.grade || "unknown",
    ok: !cfg.minGrade || gradeMeets(audit.grade, cfg.minGrade),
    failure: `grade ${audit.grade || "unknown"} is worse than min-grade ${cfg.minGrade}`,
  });
  checks.push({
    name: "No critical findings",
    enforced: Boolean(cfg.failOnCritical),
    requirement: cfg.failOnCritical ? "0 critical findings" : "disabled (fail-on-critical false)",
    actual: `${audit.counts.critical} critical`,
    ok: !cfg.failOnCritical || audit.counts.critical === 0,
    failure: `${audit.counts.critical} critical finding${audit.counts.critical === 1 ? "" : "s"} found (fail-on-critical is true)`,
  });
  const failures = checks.filter((c) => c.enforced && !c.ok).map((c) => c.failure);
  return { passed: failures.length === 0, checks, failures };
}
