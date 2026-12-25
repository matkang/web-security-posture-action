"use strict";
import fs from "node:fs";
import {
  readConfig, callAuditApi, extractAudit, evaluateGates, COMMENT_MARKER,
} from "./core.mjs";
import { buildReport, buildComment } from "./report.mjs";

const escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

export function annotate(kind, message, props = {}) {
  const p = Object.entries(props)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${k}=${escProp(v)}`)
    .join(",");
  process.stdout.write(`::${kind}${p ? " " + p : ""}::${escData(message)}\n`);
}

/** Set an action output; multiline-safe (heredoc delimiter) for report-json. */
export function setOutput(name, value, env = process.env) {
  const v = String(value ?? "");
  let line;
  if (v.includes("\n") || v.includes("\r")) {
    let delim = "ghadelim_" + Math.random().toString(36).slice(2);
    while (v.includes(delim)) delim += "x";
    line = `${name}<<${delim}\n${v}\n${delim}\n`;
  } else {
    line = `${name}=${v}\n`;
  }
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, line);
  else process.stdout.write(`[output] ${name}=${v.length > 300 ? v.slice(0, 300) + "…" : v}\n`);
}

export function appendSummary(md, env = process.env) {
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, md + "\n");
}

async function ghRequest(fetchFn, method, url, token, body) {
  const res = await fetchFn(url, {
    method,
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      "user-agent": "web-security-posture-action",
      "x-github-api-version": "2022-11-28",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { ok: res.ok, status: res.status, json };
}

export function prNumberFromEvent(env = process.env) {
  const name = env.GITHUB_EVENT_NAME || "";
  if (name !== "pull_request" && name !== "pull_request_target") return null;
  if (!env.GITHUB_EVENT_PATH || !fs.existsSync(env.GITHUB_EVENT_PATH)) return null;
  try {
    const ev = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
    const n = ev.pull_request && ev.pull_request.number ? ev.pull_request.number : ev.number;
    return Number.isInteger(n) ? n : null;
  } catch {
    return null;
  }
}

export async function upsertPrComment({ token, repo, prNumber, body, apiUrl, fetchFn = fetch }) {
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

const OUTPUTS = ["score", "grade", "critical-count", "high-count", "findings-count", "report-json"];

function writeAuditOutputs(audit, env) {
  setOutput("score", audit ? audit.score : "", env);
  setOutput("grade", audit ? audit.grade : "", env);
  setOutput("critical-count", audit ? audit.counts.critical : "", env);
  setOutput("high-count", audit ? audit.counts.high : "", env);
  setOutput("findings-count", audit ? audit.findingsCount : "", env);
  setOutput("report-json", audit ? JSON.stringify(audit.raw) : "", env);
}

export async function run(env = process.env, deps = {}) {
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
      onRetry: (msg, n) => annotate("warning", `Transient error, retrying (attempt ${n}): ${msg}`),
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
          fetchFn,
        });
        if (r.ok) process.stdout.write(`PR comment ${r.action} (#${pr}).\n`);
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

  // Surface critical/high findings as annotations.
  for (const f of audit.findings) {
    const sev = String(f.severity || "").toLowerCase();
    if (sev === "critical" || sev === "high") {
      annotate(sev === "critical" ? "error" : "warning", `[${sev}] ${f.message || f.check}${f.recommendation ? " — " + f.recommendation : ""}`, { title: `Web security: ${cfg.domain}` });
    }
  }

  if (!gates.passed) {
    for (const f of gates.failures) annotate("error", `Web Security Posture gate failed for ${cfg.domain}: ${f}`);
    return 1;
  }
  process.stdout.write(`✅ ${cfg.domain}: security score ${audit.score}/100, grade ${audit.grade}, ${audit.findingsCount} findings (${audit.counts.critical} critical, ${audit.counts.high} high).\n`);
  return 0;
}

const isEntry = typeof require !== "undefined" && typeof module !== "undefined" && require.main === module;
if (isEntry || process.env.WEB_SECURITY_POSTURE_RUN === "1") {
  run().then(
    (code) => { process.exitCode = code; },
    (err) => {
      annotate("error", `Unexpected error: ${err && err.stack ? err.stack : err}`);
      process.exitCode = 1;
    },
  );
}
