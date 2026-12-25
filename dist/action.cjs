"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/main.mjs
var main_exports = {};
__export(main_exports, {
  annotate: () => annotate,
  appendSummary: () => appendSummary,
  prNumberFromEvent: () => prNumberFromEvent,
  run: () => run,
  setOutput: () => setOutput,
  upsertPrComment: () => upsertPrComment
});
module.exports = __toCommonJS(main_exports);
var import_node_fs = __toESM(require("node:fs"), 1);

// src/core.mjs
var ACTION_VERSION = "1.0.0";
var COMMENT_MARKER = "<!-- web-security-posture-action -->";
var DEFAULT_API_URL = "https://web-security-audit-api.minjae-nova.workers.dev";
var LINKS = {
  tool: "https://saas-audit-tools.minjae-nova.workers.dev",
  rapidProfile: "https://rapidapi.com/user/minjaenova",
  api: "https://web-security-audit-api.minjae-nova.workers.dev",
  repo: "https://github.com/matkang/web-security-posture-action"
};
var GRADE_ORDER = ["A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D+", "D", "D-", "F"];
var InputError = class extends Error {
};
var AuditError = class extends Error {
  constructor(message, info = {}) {
    super(message);
    this.info = info;
  }
};
function getInput(env, name, fallback = "") {
  const key = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const v = env[key] ?? env[key.replace(/-/g, "_")];
  if (v === void 0 || v === null || String(v).trim() === "") return fallback;
  return String(v).trim();
}
function parseBoolean(value, name, fallback) {
  if (value === void 0 || value === null || String(value).trim() === "") return fallback;
  const v = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new InputError(`Input "${name}" must be true or false (got "${value}").`);
}
function parseScore(value, name, fallback = 0) {
  if (value === void 0 || value === null || String(value).trim() === "") return fallback;
  const n = Number(String(value).trim());
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new InputError(`Input "${name}" must be a number between 0 and 100 (got "${value}").`);
  }
  return n;
}
function parseGrade(value, name = "min-grade") {
  if (value === void 0 || value === null || String(value).trim() === "") return "";
  const g = String(value).trim().toUpperCase().replace(/\s+/g, "");
  if (!GRADE_ORDER.includes(g)) {
    throw new InputError(`Input "${name}" must be one of ${GRADE_ORDER.join(", ")} (got "${value}").`);
  }
  return g;
}
function gradeRank(grade) {
  const i = GRADE_ORDER.indexOf(String(grade ?? "").trim().toUpperCase());
  return i === -1 ? GRADE_ORDER.length : i;
}
function gradeMeets(grade, minGrade) {
  if (!minGrade) return true;
  return gradeRank(grade) <= gradeRank(minGrade);
}
function normalizeDomain(raw) {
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
function normalizeApiUrl(raw) {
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
function readConfig(env) {
  return {
    domain: normalizeDomain(getInput(env, "domain")),
    minScore: parseScore(getInput(env, "min-score"), "min-score", 0),
    minGrade: parseGrade(getInput(env, "min-grade"), "min-grade"),
    failOnCritical: parseBoolean(getInput(env, "fail-on-critical"), "fail-on-critical", false),
    commentPr: parseBoolean(getInput(env, "comment-pr"), "comment-pr", false),
    githubToken: getInput(env, "github-token", ""),
    apiUrl: normalizeApiUrl(getInput(env, "api-url", DEFAULT_API_URL))
  };
}
var sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function retryDelayMs(res, attempt) {
  const ra = res && res.headers && typeof res.headers.get === "function" ? Number(res.headers.get("retry-after")) : NaN;
  if (Number.isFinite(ra) && ra > 0) return Math.min(ra * 1e3, 15e3);
  return Math.min(1500 * 2 ** attempt, 8e3);
}
function safeUrl(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch {
    return String(url);
  }
}
var DEFINITIVE_CODES = /* @__PURE__ */ new Set([
  "domain_not_found",
  "invalid_domain",
  "missing_domain",
  "ssrf_blocked",
  "blocked_domain",
  "unsupported_domain",
  "invalid_input"
]);
async function fetchJson(url, { headers = {}, fetchFn = fetch, timeoutMs = 6e4, retries = 3, sleepFn = sleep, onRetry = () => {
} } = {}) {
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
        redirect: "follow"
      });
    } catch (err) {
      clearTimeout(timer);
      lastErr = new AuditError(
        `Network error calling ${safeUrl(url)}: ${err && err.name === "AbortError" ? `timed out after ${timeoutMs} ms` : err && err.message || err}`,
        { kind: "network" }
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
      lastErr = new AuditError(`Error reading response from ${safeUrl(url)}: ${err && err.message || err}`, { kind: "network" });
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
    const code2 = errObj && errObj.code ? String(errObj.code) : json && typeof json?.error === "string" ? json.error : "";
    const apiMsg = json && (json.message || errObj && errObj.message || (typeof json.error === "string" ? json.error : "") || json.detail);
    const definitive = Boolean(code2 && DEFINITIVE_CODES.has(code2));
    const retryable = !definitive && (res.status === 429 || res.status === 404 || res.status === 408 || res.status >= 500 || res.ok && !json);
    lastErr = new AuditError(
      `HTTP ${res.status} from ${safeUrl(url)}${apiMsg ? `: ${String(apiMsg).slice(0, 300)}` : json ? "" : " (non-JSON response)"}`,
      {
        kind: res.status === 429 ? "rate_limit" : res.status >= 500 ? "server" : res.status === 404 ? "not_found" : "client",
        status: res.status,
        code: code2
      }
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
async function callAuditApi({ domain, apiUrl = DEFAULT_API_URL, fetchFn = fetch, sleepFn, onRetry, retries = 3 }) {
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
    throw new AuditError(`Web security audit API failed for ${domain}: ${err.message}`, err && err.info || {});
  }
}
var num = (v) => {
  const n = Number(v);
  return v === null || v === void 0 || v === "" || !Number.isFinite(n) ? null : n;
};
var SEVERITIES = ["critical", "high", "medium", "low", "info"];
function extractAudit(json) {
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
  const fs2 = json.findings_summary && typeof json.findings_summary === "object" ? json.findings_summary : null;
  if (fs2) {
    for (const s of SEVERITIES) if (num(fs2[s]) !== null) counts[s] = num(fs2[s]);
  }
  const sorted = [...findings].sort(
    (a, b) => SEVERITIES.indexOf(String(a.severity || "info").toLowerCase()) - SEVERITIES.indexOf(String(b.severity || "info").toLowerCase())
  );
  return {
    domain: json.domain || "",
    score,
    grade: String(json.grade || "").toUpperCase(),
    headersScore: num(json.headers_score),
    headersGrade: json.headers_grade || "",
    counts,
    findingsCount: findings.length || (fs2 ? SEVERITIES.reduce((a, s) => a + counts[s], 0) : 0),
    findings: sorted,
    raw: json
  };
}
function evaluateGates(cfg, audit) {
  const checks = [];
  checks.push({
    name: "Minimum score",
    enforced: cfg.minScore > 0,
    requirement: cfg.minScore > 0 ? `score >= ${cfg.minScore}` : "disabled (min-score 0)",
    actual: String(audit.score),
    ok: !(cfg.minScore > 0) || audit.score >= cfg.minScore,
    failure: `security score ${audit.score} is below min-score ${cfg.minScore}`
  });
  checks.push({
    name: "Minimum grade",
    enforced: Boolean(cfg.minGrade),
    requirement: cfg.minGrade ? `grade ${cfg.minGrade} or better` : "disabled (no min-grade)",
    actual: audit.grade || "unknown",
    ok: !cfg.minGrade || gradeMeets(audit.grade, cfg.minGrade),
    failure: `grade ${audit.grade || "unknown"} is worse than min-grade ${cfg.minGrade}`
  });
  checks.push({
    name: "No critical findings",
    enforced: Boolean(cfg.failOnCritical),
    requirement: cfg.failOnCritical ? "0 critical findings" : "disabled (fail-on-critical false)",
    actual: `${audit.counts.critical} critical`,
    ok: !cfg.failOnCritical || audit.counts.critical === 0,
    failure: `${audit.counts.critical} critical finding${audit.counts.critical === 1 ? "" : "s"} found (fail-on-critical is true)`
  });
  const failures = checks.filter((c) => c.enforced && !c.ok).map((c) => c.failure);
  return { passed: failures.length === 0, checks, failures };
}

// src/report.mjs
var esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
var code = (s, max = 90) => {
  let v = String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/`/g, "'").trim();
  if (v.length > max) v = v.slice(0, max - 1) + "\u2026";
  return v ? "`" + v + "`" : "\u2014";
};
var yn = (b, yes = "\u2705 yes", no = "\u274C no") => b === true ? yes : b === false ? no : "\u2014 unknown";
var day = (iso) => iso ? String(iso).slice(0, 10) : "\u2014";
function gradeBadge(grade) {
  const g = String(grade || "?").toUpperCase();
  const icon = g.startsWith("A") ? "\u{1F7E2}" : g.startsWith("B") ? "\u{1F7E2}" : g.startsWith("C") ? "\u{1F7E1}" : g.startsWith("D") ? "\u{1F7E0}" : "\u{1F534}";
  return `${icon} **${esc(g)}**`;
}
function headerRows(sh) {
  const rows = [];
  const h = sh || {};
  const hsts = h.strict_transport_security || {};
  rows.push([
    "Strict-Transport-Security",
    hsts.present ? hsts.valid === false ? "\u26A0\uFE0F present (weak)" : "\u2705 present" : "\u274C missing",
    hsts.present ? `max-age ${hsts.max_age ?? "?"}${hsts.include_subdomains ? ", includeSubDomains" : ""}${hsts.preload ? ", preload" : ""}` : "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`"
  ]);
  const csp = h.content_security_policy || {};
  let cspStatus = "\u274C missing";
  if (csp.present) cspStatus = csp.unsafe_inline || csp.unsafe_eval || csp.wildcard ? "\u26A0\uFE0F present (permissive)" : "\u2705 present";
  else if (csp.report_only_present) cspStatus = "\u26A0\uFE0F report-only";
  const cspNotes = [];
  if (csp.present) {
    if (csp.directive_count) cspNotes.push(`${csp.directive_count} directives`);
    if (csp.unsafe_inline) cspNotes.push("allows 'unsafe-inline' scripts");
    if (csp.unsafe_eval) cspNotes.push("allows 'unsafe-eval'");
    if (csp.wildcard) cspNotes.push("wildcard sources");
    if (csp.has_nonce_or_hash) cspNotes.push("uses nonce/hash");
  }
  rows.push(["Content-Security-Policy", cspStatus, cspNotes.join(", ") || (csp.present ? code(csp.raw, 70) : "Define a CSP to mitigate XSS and injection")]);
  const xfo = h.x_frame_options || {};
  rows.push([
    "X-Frame-Options / frame-ancestors",
    xfo.protected ? "\u2705 protected" : xfo.present ? "\u26A0\uFE0F present (invalid)" : "\u274C missing",
    xfo.present ? code(xfo.raw, 60) + (xfo.superseded_by_csp_frame_ancestors ? " (CSP frame-ancestors set)" : "") : "Prevent clickjacking with CSP `frame-ancestors` or `X-Frame-Options`"
  ]);
  const xcto = h.x_content_type_options || {};
  rows.push(["X-Content-Type-Options", xcto.nosniff ? "\u2705 nosniff" : xcto.present ? "\u26A0\uFE0F present (not nosniff)" : "\u274C missing", xcto.present ? code(xcto.raw, 40) : "Add `X-Content-Type-Options: nosniff`"]);
  const rp = h.referrer_policy || {};
  const rpIcon = !rp.present ? "\u274C missing" : rp.classification === "weak" ? "\u26A0\uFE0F weak" : rp.classification === "moderate" ? "\u{1F7E1} moderate" : "\u2705 " + esc(rp.classification || "set");
  rows.push(["Referrer-Policy", rpIcon, rp.present ? code(rp.effective || rp.raw, 60) : "Add `Referrer-Policy: strict-origin-when-cross-origin`"]);
  const pp = h.permissions_policy || {};
  rows.push(["Permissions-Policy", pp.present ? "\u2705 present" : "\u274C missing", pp.present ? code(pp.raw, 70) : "Disable unused browser features (camera, microphone, geolocation)"]);
  const coop = h.cross_origin_opener_policy || {};
  rows.push(["Cross-Origin-Opener-Policy", coop.present ? coop.isolating ? "\u2705 isolating" : "\u{1F7E1} " + esc(coop.value || "present") : "\u2796 not set", coop.present ? code(coop.raw, 60) : "Optional: `same-origin` isolates the browsing context"]);
  const coep = h.cross_origin_embedder_policy || {};
  rows.push(["Cross-Origin-Embedder-Policy", coep.present ? "\u2705 " + esc(coep.value || "present") : "\u2796 not set", coep.present ? code(coep.raw, 60) : "Only needed for cross-origin isolation"]);
  const corp = h.cross_origin_resource_policy || {};
  rows.push(["Cross-Origin-Resource-Policy", corp.present ? "\u2705 " + esc(corp.value || "present") : "\u2796 not set", corp.present ? code(corp.raw, 60) : "Optional: `same-origin` / `same-site` for sensitive resources"]);
  return rows;
}
var SEV_ICON = { critical: "\u{1F7E5} critical", high: "\u{1F7E7} high", medium: "\u{1F7E8} medium", low: "\u{1F7E6} low", info: "\u2B1C info" };
function buildReport({ cfg, audit, gates, error = "", compact = false }) {
  const L = [];
  const domain = audit && audit.domain || cfg.domain;
  L.push(`## \u{1F6E1}\uFE0F Web Security Posture \u2014 ${esc(domain)}`, "");
  if (error || !audit) {
    L.push(`> \u274C **Audit failed:** ${esc(error || "no audit result")}`, "");
    L.push("---", footer());
    return L.join("\n") + "\n";
  }
  const c = audit.counts;
  const raw = audit.raw || {};
  L.push("| Overall score | Grade | Headers score | Critical | High | Medium | Low | Info |", "|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|");
  L.push(
    `| **${audit.score}/100** | ${gradeBadge(audit.grade)} | ${audit.headersScore ?? "\u2014"}/100${audit.headersGrade ? " (" + esc(audit.headersGrade) + ")" : ""} | ${c.critical ? "\u{1F7E5} " : ""}${c.critical} | ${c.high ? "\u{1F7E7} " : ""}${c.high} | ${c.medium} | ${c.low} | ${c.info} |`,
    ""
  );
  L.push(gates.passed ? "> \u2705 **All configured CI gates passed.**" : `> \u274C **CI gate failed:** ${gates.failures.map(esc).join("; ")}`, "");
  const rc = raw.redirect_chain || {};
  const https = raw.https || {};
  L.push("### \u{1F512} Transport & HTTPS", "", "| Check | Status | Detail |", "|---|---|---|");
  L.push(`| HTTPS reachable | ${yn(https.reachable)} | ${https.status ? "HTTP " + esc(https.status) + " at " : ""}${esc(https.final_url || https.url || "")}${https.error ? " (" + esc(typeof https.error === "string" ? https.error : https.error.message || "error") + ")" : ""} |`);
  L.push(`| HTTP \u2192 HTTPS redirect | ${rc.https_enforced ? "\u2705 enforced" : rc.upgrades_to_https ? "\u{1F7E1} upgrades" : "\u274C not enforced"} | ${rc.http_status ? "HTTP " + esc(rc.http_status) : ""}${rc.final_url ? " \u2192 " + esc(rc.final_url) : ""}${rc.permanent_redirect ? " (permanent)" : ""} |`);
  if (https.downgraded_to_http) L.push("| HTTPS downgrade | \u274C downgraded to HTTP | HTTPS requests end on plain HTTP |");
  const cors = raw.cors || {};
  if (cors.status) L.push(`| CORS policy | ${cors.misconfigured ? "\u274C misconfigured" : "\u2705 " + esc(cors.status)} | ${cors.allow_origin ? "Access-Control-Allow-Origin: " + code(cors.allow_origin, 50) : "no cross-origin sharing detected"} |`);
  L.push("");
  L.push("### \u{1F9F1} Security headers", "", "| Header | Status | Value / note |", "|---|---|---|");
  for (const [a, b, d] of headerRows(raw.security_headers)) L.push(`| ${a} | ${b} | ${d} |`);
  const ck = raw.cookies || {};
  if (ck.count !== void 0) {
    const issues = [];
    if (Array.isArray(ck.missing_secure) && ck.missing_secure.length) issues.push(`${ck.missing_secure.length} missing Secure`);
    if (Array.isArray(ck.missing_httponly) && ck.missing_httponly.length) issues.push(`${ck.missing_httponly.length} missing HttpOnly`);
    if (Array.isArray(ck.missing_samesite) && ck.missing_samesite.length) issues.push(`${ck.missing_samesite.length} missing SameSite`);
    L.push(`| Cookies (${ck.count}) | ${ck.count === 0 ? "\u2796 none set" : issues.length ? "\u26A0\uFE0F " + issues.join(", ") : "\u2705 flags OK"} | ${ck.count ? "attributes only; values are never returned" : ""} |`);
  }
  const leak = raw.information_leakage || {};
  if (leak.server !== void 0 || leak.x_powered_by !== void 0) {
    const leaked = [leak.server ? "Server: " + leak.server : "", leak.x_powered_by ? "X-Powered-By: " + leak.x_powered_by : ""].filter(Boolean).join(", ");
    L.push(`| Technology disclosure | ${leak.leaks_version ? "\u26A0\uFE0F version exposed" : leak.leaks_technology ? "\u{1F7E1} technology exposed" : "\u2705 minimal"} | ${esc(leaked) || "no Server / X-Powered-By banner"} |`);
  }
  L.push("");
  const ct = raw.certificate_transparency || {};
  L.push("### \u{1F4DC} TLS certificates (Certificate Transparency)", "", "| Check | Value |", "|---|---|");
  if (!ct.ct_status || ct.ct_status !== "ok") {
    L.push(`| CT log lookup | \u26A0\uFE0F ${esc(ct.ct_status || "unavailable")} |`);
  } else {
    const lc = ct.latest_certificate || {};
    L.push(`| Logged certificates | ${esc(ct.total_logged_certificates ?? "\u2014")} total, ${esc(ct.active_certificates ?? "\u2014")} currently active |`);
    L.push(`| Latest certificate | ${esc(lc.common_name || "\u2014")}${lc.not_after ? " (valid until " + day(lc.not_after) + ")" : ""} |`);
    L.push(`| Latest issuer | ${esc(ct.latest_issuer || lc.issuer || "\u2014")} |`);
    const dLeft = ct.days_until_nearest_expiry;
    const dLatest = ct.days_until_latest_active_expiry;
    L.push(`| Nearest active expiry | ${day(ct.nearest_active_expiry)}${dLeft !== void 0 && dLeft !== null ? ` (${esc(dLeft)} days)` : ""} |`);
    L.push(`| Latest active expiry | ${day(ct.latest_active_expiry)}${dLatest !== void 0 && dLatest !== null ? ` (${esc(dLatest)} days)` : ""}${typeof dLatest === "number" && dLatest < 14 ? " \u26A0\uFE0F renew soon" : ""} |`);
    L.push(`| Wildcard certificate | ${ct.active_wildcard_present ? "yes (active)" : ct.wildcard_present ? "yes (logged)" : "no"} |`);
  }
  L.push("");
  const dns = raw.dns || {};
  const caa = dns.caa || {};
  const dnssec = dns.dnssec || {};
  const dmarc = dns.dmarc || {};
  L.push("### \u{1F310} DNS: CAA, DNSSEC & DMARC", "", "| Check | Status | Detail |", "|---|---|---|");
  L.push(
    `| CAA records | ${caa.configured ? "\u2705 configured" : "\u274C none"} | ${caa.configured ? "authorized CAs: " + esc((caa.authorized_cas || []).join(", ") || "none (issuance restricted)") + (caa.inherited_from ? " (inherited from " + esc(caa.inherited_from) + ")" : "") : "any CA may issue certificates for this domain"} |`
  );
  L.push(`| DNSSEC | ${dnssec.enabled ? dnssec.validated ? "\u2705 enabled & validated" : "\u{1F7E1} enabled (not validated)" : "\u274C not enabled"} | ${esc(dnssec.checked_name || domain)} |`);
  L.push(`| DMARC | ${dmarc.present ? (["reject", "quarantine"].includes(String(dmarc.policy)) ? "\u2705" : "\u26A0\uFE0F") + " p=" + esc(dmarc.policy || "?") : "\u274C missing"} | ${dmarc.present ? code(dmarc.record, 90) : "add a DMARC record to protect against email spoofing"} |`);
  L.push("");
  const st = raw.security_txt || {};
  L.push("### \u{1F4C4} security.txt (RFC 9116)", "", "| Check | Value |", "|---|---|");
  L.push(`| Present | ${st.present ? "\u2705 yes" : "\u274C no"} |`);
  if (st.present) {
    L.push(`| Valid | ${st.valid ? "\u2705 yes" : "\u26A0\uFE0F no"}${Array.isArray(st.issues) && st.issues.length ? " \u2014 " + esc(st.issues.join(", ")) : ""} |`);
    L.push(`| Location | ${esc(st.final_url || st.url || "")}${st.served_over_https === false ? " (not HTTPS)" : ""} |`);
    L.push(`| Contact | ${Array.isArray(st.contact) && st.contact.length ? esc(st.contact.join(", ")) : "\u2014 missing"} |`);
    L.push(`| Expires | ${day(st.expires_iso || st.expires)}${st.expired ? " \u274C expired" : st.days_until_expiry !== void 0 && st.days_until_expiry !== null ? ` (${esc(st.days_until_expiry)} days left)` : ""} |`);
    L.push(`| Signed | ${st.signed ? "yes" : "no"} |`);
  } else {
    L.push("| Recommendation | Publish `/.well-known/security.txt` with `Contact` and `Expires` so researchers can report vulnerabilities |");
  }
  L.push("");
  L.push(`### \u{1F50E} Findings (${audit.findingsCount}), prioritized`, "");
  if (!audit.findings.length) {
    L.push("No findings \u2014 excellent posture. \u{1F389}", "");
  } else {
    L.push("| # | Severity | Category | Finding | Recommendation |", "|---:|---|---|---|---|");
    const limit = compact ? 10 : 30;
    audit.findings.slice(0, limit).forEach((f, i) => {
      const sev = String(f.severity || "info").toLowerCase();
      L.push(`| ${i + 1} | ${SEV_ICON[sev] || esc(sev)} | ${esc(f.category || "")} | ${esc(f.message || f.check || "")} | ${esc(f.recommendation || "")} |`);
    });
    if (audit.findings.length > limit) L.push(`| | | | \u2026 ${audit.findings.length - limit} more in the \`report-json\` output | |`);
    L.push("");
  }
  L.push("### \u{1F6A6} CI gates", "", "| Gate | Requirement | Actual | Result |", "|---|---|---|---|");
  for (const g of gates.checks) {
    L.push(`| ${esc(g.name)} | ${esc(g.requirement)} | ${esc(g.actual)} | ${!g.enforced ? "\u2796 skipped" : g.ok ? "\u2705 pass" : "\u274C fail"} |`);
  }
  L.push("");
  L.push("---", footer());
  return L.join("\n") + "\n";
}
function footer() {
  return `<sub>\u{1F6E1}\uFE0F Powered by the <a href="${LINKS.tool}">Web Security Audit tool</a> \xB7 API access on <a href="${LINKS.rapidProfile}">RapidAPI (minjaenova)</a> \xB7 <a href="${LINKS.repo}">web-security-posture-action</a> v${ACTION_VERSION}</sub>`;
}
function buildComment(args) {
  return COMMENT_MARKER + "\n" + buildReport({ ...args, compact: true });
}

// src/main.mjs
var escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
var escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
function annotate(kind, message, props = {}) {
  const p = Object.entries(props).filter(([, v]) => v !== void 0 && v !== null && v !== "").map(([k, v]) => `${k}=${escProp(v)}`).join(",");
  process.stdout.write(`::${kind}${p ? " " + p : ""}::${escData(message)}
`);
}
function setOutput(name, value, env = process.env) {
  const v = String(value ?? "");
  let line;
  if (v.includes("\n") || v.includes("\r")) {
    let delim = "ghadelim_" + Math.random().toString(36).slice(2);
    while (v.includes(delim)) delim += "x";
    line = `${name}<<${delim}
${v}
${delim}
`;
  } else {
    line = `${name}=${v}
`;
  }
  if (env.GITHUB_OUTPUT) import_node_fs.default.appendFileSync(env.GITHUB_OUTPUT, line);
  else process.stdout.write(`[output] ${name}=${v.length > 300 ? v.slice(0, 300) + "\u2026" : v}
`);
}
function appendSummary(md, env = process.env) {
  if (env.GITHUB_STEP_SUMMARY) import_node_fs.default.appendFileSync(env.GITHUB_STEP_SUMMARY, md + "\n");
}
async function ghRequest(fetchFn, method, url, token, body) {
  const res = await fetchFn(url, {
    method,
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      "user-agent": "web-security-posture-action",
      "x-github-api-version": "2022-11-28"
    },
    body: body ? JSON.stringify(body) : void 0
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
  }
  return { ok: res.ok, status: res.status, json };
}
function prNumberFromEvent(env = process.env) {
  const name = env.GITHUB_EVENT_NAME || "";
  if (name !== "pull_request" && name !== "pull_request_target") return null;
  if (!env.GITHUB_EVENT_PATH || !import_node_fs.default.existsSync(env.GITHUB_EVENT_PATH)) return null;
  try {
    const ev = JSON.parse(import_node_fs.default.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    const n = ev.pull_request && ev.pull_request.number ? ev.pull_request.number : ev.number;
    return Number.isInteger(n) ? n : null;
  } catch {
    return null;
  }
}
async function upsertPrComment({ token, repo, prNumber, body, apiUrl, fetchFn = fetch }) {
  const base = (apiUrl || "https://api.github.com").replace(/\/$/, "");
  let existing = null;
  for (let page = 1; page <= 10 && !existing; page++) {
    const list = await ghRequest(fetchFn, "GET", `${base}/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`, token);
    if (!list.ok) return { ok: false, reason: `listing PR comments failed: HTTP ${list.status}` };
    const comments = Array.isArray(list.json) ? list.json : [];
    existing = comments.find((c) => typeof c.body === "string" && c.body.includes(COMMENT_MARKER)) || null;
    if (comments.length < 100) break;
  }
  if (existing) {
    const upd = await ghRequest(fetchFn, "PATCH", `${base}/repos/${repo}/issues/comments/${existing.id}`, token, { body });
    return upd.ok ? { ok: true, action: "updated", id: existing.id } : { ok: false, reason: `updating PR comment failed: HTTP ${upd.status}` };
  }
  const created = await ghRequest(fetchFn, "POST", `${base}/repos/${repo}/issues/${prNumber}/comments`, token, { body });
  return created.ok ? { ok: true, action: "created", id: created.json && created.json.id } : { ok: false, reason: `creating PR comment failed: HTTP ${created.status}` };
}
var OUTPUTS = ["score", "grade", "critical-count", "high-count", "findings-count", "report-json"];
function writeAuditOutputs(audit, env) {
  setOutput("score", audit ? audit.score : "", env);
  setOutput("grade", audit ? audit.grade : "", env);
  setOutput("critical-count", audit ? audit.counts.critical : "", env);
  setOutput("high-count", audit ? audit.counts.high : "", env);
  setOutput("findings-count", audit ? audit.findingsCount : "", env);
  setOutput("report-json", audit ? JSON.stringify(audit.raw) : "", env);
}
async function run(env = process.env, deps = {}) {
  const fetchFn = deps.fetchFn || fetch;
  const sleepFn = deps.sleepFn;
  let cfg;
  try {
    cfg = readConfig(env);
  } catch (err) {
    annotate("error", err.message);
    for (const o of OUTPUTS) setOutput(o, "", env);
    return 1;
  }
  let audit = null;
  let error = "";
  try {
    const json = await callAuditApi({
      domain: cfg.domain,
      apiUrl: cfg.apiUrl,
      fetchFn,
      sleepFn,
      onRetry: (msg, n) => annotate("warning", `Transient error, retrying (attempt ${n}): ${msg}`)
    });
    audit = extractAudit(json);
  } catch (err) {
    error = err && err.message ? err.message : String(err);
  }
  const gates = audit ? evaluateGates(cfg, audit) : { passed: false, checks: [], failures: [error] };
  writeAuditOutputs(audit, env);
  const reportArgs = { cfg, audit, gates, error };
  const summary = buildReport(reportArgs);
  appendSummary(summary, env);
  process.stdout.write("\n" + summary.replace(/<\/?sub>/g, "").replace(/<\/?a[^>]*>/g, "") + "\n");
  if (cfg.commentPr) {
    const pr = prNumberFromEvent(env);
    if (pr && cfg.githubToken && env.GITHUB_REPOSITORY) {
      try {
        const r = await upsertPrComment({
          token: cfg.githubToken,
          repo: env.GITHUB_REPOSITORY,
          prNumber: pr,
          body: buildComment(reportArgs),
          apiUrl: env.GITHUB_API_URL,
          fetchFn
        });
        if (r.ok) process.stdout.write(`PR comment ${r.action} (#${pr}).
`);
        else annotate("warning", `Could not post PR comment: ${r.reason}. Grant "pull-requests: write" to GITHUB_TOKEN if you want PR comments.`);
      } catch (e) {
        annotate("warning", `Could not post PR comment: ${e.message}`);
      }
    } else if (pr && !cfg.githubToken) {
      process.stdout.write("comment-pr is true but no github-token was provided; skipping PR comment.\n");
    } else if (!pr) {
      process.stdout.write("comment-pr is true but this is not a pull_request event; skipping PR comment.\n");
    }
  }
  if (error || !audit) {
    annotate("error", `Web Security Posture audit failed for ${cfg.domain}: ${error}`);
    return 1;
  }
  for (const f of audit.findings) {
    const sev = String(f.severity || "").toLowerCase();
    if (sev === "critical" || sev === "high") {
      annotate(sev === "critical" ? "error" : "warning", `[${sev}] ${f.message || f.check}${f.recommendation ? " \u2014 " + f.recommendation : ""}`, { title: `Web security: ${cfg.domain}` });
    }
  }
  if (!gates.passed) {
    for (const f of gates.failures) annotate("error", `Web Security Posture gate failed for ${cfg.domain}: ${f}`);
    return 1;
  }
  process.stdout.write(`\u2705 ${cfg.domain}: security score ${audit.score}/100, grade ${audit.grade}, ${audit.findingsCount} findings (${audit.counts.critical} critical, ${audit.counts.high} high).
`);
  return 0;
}
var isEntry = typeof require !== "undefined" && typeof module !== "undefined" && require.main === module;
if (isEntry || process.env.WEB_SECURITY_POSTURE_RUN === "1") {
  run().then(
    (code2) => {
      process.exitCode = code2;
    },
    (err) => {
      annotate("error", `Unexpected error: ${err && err.stack ? err.stack : err}`);
      process.exitCode = 1;
    }
  );
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  annotate,
  appendSummary,
  prNumberFromEvent,
  run,
  setOutput,
  upsertPrComment
});
