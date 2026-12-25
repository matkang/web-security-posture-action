import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import {
  normalizeDomain, normalizeApiUrl, parseBoolean, parseScore, parseGrade, gradeMeets, readConfig,
  evaluateGates, extractAudit, fetchJson, COMMENT_MARKER, DEFAULT_API_URL,
} from "../src/core.mjs";
import { buildReport, buildComment } from "../src/report.mjs";
import { upsertPrComment, prNumberFromEvent, setOutput } from "../src/main.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(here, "..");
const bundle = path.join(rootDir, "dist", "action.cjs");
const noSleep = async () => {};

const sample = {
  success: true,
  domain: "example.com",
  security_score: 72,
  grade: "B",
  headers_score: 70,
  headers_grade: "B",
  https: { reachable: true, status: 200, final_url: "https://example.com/", downgraded_to_http: false },
  redirect_chain: { http_status: 301, final_url: "https://example.com/", https_enforced: true, permanent_redirect: true },
  security_headers: {
    strict_transport_security: { present: true, raw: "max-age=31536000", max_age: 31536000, valid: true },
    content_security_policy: { present: false, report_only_present: false },
    x_frame_options: { present: true, raw: "DENY", protected: true },
    x_content_type_options: { present: true, raw: "nosniff", nosniff: true },
    referrer_policy: { present: false },
    permissions_policy: { present: false },
  },
  cookies: { count: 1, missing_secure: [], missing_httponly: ["sid"], missing_samesite: [] },
  cors: { status: "not_enabled", misconfigured: false },
  information_leakage: { server: "nginx", leaks_version: false, leaks_technology: true },
  dns: {
    caa: { configured: true, authorized_cas: ["letsencrypt.org"] },
    dnssec: { enabled: false, checked_name: "example.com" },
    dmarc: { present: true, policy: "reject", record: "v=DMARC1; p=reject" },
  },
  certificate_transparency: {
    ct_status: "ok", total_logged_certificates: 12, active_certificates: 3,
    latest_issuer: "CN=R3", latest_certificate: { common_name: "example.com", not_after: "2027-03-01T00:00:00Z" },
    nearest_active_expiry: "2027-01-10T00:00:00Z", days_until_nearest_expiry: 15,
    latest_active_expiry: "2027-03-01T00:00:00Z", days_until_latest_active_expiry: 65,
  },
  security_txt: { present: true, valid: true, url: "https://example.com/.well-known/security.txt", contact: ["mailto:security@example.com"], expires_iso: "2027-06-01T00:00:00Z", days_until_expiry: 150, signed: false },
  findings: [
    { severity: "low", category: "headers", check: "referrer_policy", message: "Referrer-Policy header is missing.", recommendation: "Add strict-origin-when-cross-origin." },
    { severity: "critical", category: "headers", check: "csp", message: "Critical | issue <script>", recommendation: "Fix it" },
    { severity: "high", category: "transport", check: "hsts", message: "HSTS missing", recommendation: "Add HSTS" },
  ],
  findings_summary: { critical: 1, high: 1, medium: 0, low: 1, info: 0 },
};

// ---------- action.yml metadata ----------
const meta = YAML.parse(fs.readFileSync(path.join(rootDir, "action.yml"), "utf8"));

test("action.yml: Marketplace name, branding and runtime", () => {
  assert.equal(meta.name, "Web Security Posture");
  assert.equal(meta.branding.icon, "shield");
  assert.equal(meta.branding.color, "green");
  assert.equal(meta.runs.using, "node24");
  assert.equal(meta.runs.main, "dist/action.cjs");
  assert.ok(fs.existsSync(bundle), "dist/action.cjs must be committed");
});

test("action.yml: description is at most 120 characters", () => {
  assert.equal(typeof meta.description, "string");
  assert.ok(meta.description.length <= 120, `description is ${meta.description.length} chars`);
  assert.ok(meta.description.length > 20);
});

test("action.yml: inputs, defaults and outputs", () => {
  const i = meta.inputs;
  assert.equal(i.domain.required, true);
  assert.equal(String(i["min-score"].default), "0");
  assert.equal(String(i["min-grade"].default), "");
  assert.equal(String(i["fail-on-critical"].default), "false");
  assert.equal(String(i["comment-pr"].default), "false");
  assert.equal(i["github-token"].required, false);
  assert.equal(i["api-url"].default, DEFAULT_API_URL);
  for (const o of ["score", "grade", "critical-count", "high-count", "findings-count", "report-json"]) assert.ok(meta.outputs[o], `missing output ${o}`);
});

test("bundle is self-contained (only node: builtins are required)", () => {
  const src = fs.readFileSync(bundle, "utf8");
  const reqs = [...src.matchAll(/require\(["']([^"']+)["']\)/g)].map((m) => m[1]);
  assert.ok(reqs.length > 0);
  for (const r of reqs) assert.ok(r.startsWith("node:"), `unexpected external require: ${r}`);
});

test("repository contains no workflow files (gh token lacks workflow scope)", () => {
  assert.ok(!fs.existsSync(path.join(rootDir, ".github", "workflows")));
});

// ---------- inputs ----------
test("normalizeDomain accepts bare domains, URLs, ports, uppercase and trailing dots", () => {
  assert.equal(normalizeDomain("stripe.com"), "stripe.com");
  assert.equal(normalizeDomain("https://example.com"), "example.com");
  assert.equal(normalizeDomain("https://WWW.Stripe.com./docs?a=1#x"), "www.stripe.com");
  assert.equal(normalizeDomain("http://example.com:8080/path"), "example.com");
  assert.equal(normalizeDomain("//example.com"), "example.com");
  assert.equal(normalizeDomain("<https://example.com>"), "example.com");
  assert.equal(normalizeDomain("münchen.de"), "xn--mnchen-3ya.de");
});

test("normalizeDomain rejects empty, invalid, IP and internal hosts", () => {
  for (const bad of ["", "   ", "not a domain", "localhost", "127.0.0.1", "http://10.0.0.1", "foo.local", "ftp://stripe.com", "nodots", "a..com", "-bad.com"]) {
    assert.throws(() => normalizeDomain(bad), /domain/i, `should reject ${JSON.stringify(bad)}`);
  }
});

test("boolean, score and grade parsing", () => {
  assert.equal(parseBoolean("TRUE", "x", false), true);
  assert.equal(parseBoolean("", "x", false), false);
  assert.equal(parseBoolean("no", "x", true), false);
  assert.throws(() => parseBoolean("maybe", "x", false), /true or false/);
  assert.equal(parseScore("", "min-score", 0), 0);
  assert.equal(parseScore("85", "min-score", 0), 85);
  assert.throws(() => parseScore("101", "min-score"), /between 0 and 100/);
  assert.throws(() => parseScore("abc", "min-score"), /between 0 and 100/);
  assert.equal(parseGrade(""), "");
  assert.equal(parseGrade(" b "), "B");
  assert.equal(parseGrade("a+"), "A+");
  assert.throws(() => parseGrade("Z"), /min-grade/);
});

test("grade comparison: A+ best, F worst", () => {
  assert.equal(gradeMeets("A+", "A"), true);
  assert.equal(gradeMeets("A", "A"), true);
  assert.equal(gradeMeets("B", "A"), false);
  assert.equal(gradeMeets("B", "B"), true);
  assert.equal(gradeMeets("C", "B"), false);
  assert.equal(gradeMeets("F", "D"), false);
  assert.equal(gradeMeets("A", ""), true);
  assert.equal(gradeMeets("", "D"), false);
});

test("api-url normalization", () => {
  assert.equal(normalizeApiUrl(""), DEFAULT_API_URL);
  assert.equal(normalizeApiUrl("https://api.example.com/"), "https://api.example.com");
  assert.equal(normalizeApiUrl("http://127.0.0.1:1234"), "http://127.0.0.1:1234");
  assert.throws(() => normalizeApiUrl("ftp://x"), /api-url/);
  assert.throws(() => normalizeApiUrl("not a url"), /api-url/);
});

test("readConfig reads GitHub-style INPUT_ env vars with defaults", () => {
  const cfg = readConfig({ INPUT_DOMAIN: "https://example.com/x" });
  assert.deepEqual(cfg, {
    domain: "example.com", minScore: 0, minGrade: "", failOnCritical: false, commentPr: false, githubToken: "", apiUrl: DEFAULT_API_URL,
  });
  const cfg2 = readConfig({
    INPUT_DOMAIN: "a.com", INPUT_MIN_SCORE: "60", "INPUT_MIN-GRADE": "b", INPUT_FAIL_ON_CRITICAL: "true",
    INPUT_COMMENT_PR: "true", INPUT_GITHUB_TOKEN: "tok", INPUT_API_URL: "https://custom.example/",
  });
  assert.equal(cfg2.minScore, 60);
  assert.equal(cfg2.minGrade, "B");
  assert.equal(cfg2.failOnCritical, true);
  assert.equal(cfg2.commentPr, true);
  assert.equal(cfg2.githubToken, "tok");
  assert.equal(cfg2.apiUrl, "https://custom.example");
  assert.throws(() => readConfig({}), /required/);
});

// ---------- extraction & gates ----------
test("extractAudit normalizes score, grade, counts and sorts findings by severity", () => {
  const a = extractAudit(sample);
  assert.equal(a.score, 72);
  assert.equal(a.grade, "B");
  assert.deepEqual(a.counts, { critical: 1, high: 1, medium: 0, low: 1, info: 0 });
  assert.equal(a.findingsCount, 3);
  assert.deepEqual(a.findings.map((f) => f.severity), ["critical", "high", "low"]);
});

test("extractAudit counts findings when findings_summary is absent", () => {
  const { findings_summary, ...rest } = sample;
  const a = extractAudit(rest);
  assert.equal(a.counts.critical, 1);
  assert.equal(a.counts.low, 1);
  assert.equal(a.findingsCount, 3);
});

test("extractAudit rejects unsuccessful or malformed responses", () => {
  assert.throws(() => extractAudit({ success: false, error: { message: "nope" } }), /nope/);
  assert.throws(() => extractAudit({ success: true }), /security_score/);
  assert.throws(() => extractAudit(null), /empty/);
});

const cfgOf = (o = {}) => ({ domain: "example.com", minScore: 0, minGrade: "", failOnCritical: false, commentPr: false, githubToken: "", apiUrl: DEFAULT_API_URL, ...o });

test("gates: defaults pass even with critical findings", () => {
  const g = evaluateGates(cfgOf(), extractAudit(sample));
  assert.equal(g.passed, true);
  assert.ok(g.checks.every((c) => !c.enforced));
});

test("gates: min-score fails when score is lower", () => {
  assert.equal(evaluateGates(cfgOf({ minScore: 72 }), extractAudit(sample)).passed, true);
  const g = evaluateGates(cfgOf({ minScore: 80 }), extractAudit(sample));
  assert.equal(g.passed, false);
  assert.match(g.failures[0], /below min-score 80/);
});

test("gates: min-grade fails when grade is worse", () => {
  assert.equal(evaluateGates(cfgOf({ minGrade: "B" }), extractAudit(sample)).passed, true);
  assert.equal(evaluateGates(cfgOf({ minGrade: "C" }), extractAudit(sample)).passed, true);
  const g = evaluateGates(cfgOf({ minGrade: "A" }), extractAudit(sample));
  assert.equal(g.passed, false);
  assert.match(g.failures[0], /worse than min-grade A/);
});

test("gates: fail-on-critical fails on critical findings and multiple failures accumulate", () => {
  const g = evaluateGates(cfgOf({ failOnCritical: true, minScore: 90 }), extractAudit(sample));
  assert.equal(g.passed, false);
  assert.equal(g.failures.length, 2);
  const clean = extractAudit({ ...sample, findings: [], findings_summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } });
  assert.equal(evaluateGates(cfgOf({ failOnCritical: true }), clean).passed, true);
});

// ---------- HTTP retry ----------
function fakeFetch(responses) {
  const calls = [];
  const fn = async (url) => {
    calls.push(url);
    const r = responses.shift();
    if (r instanceof Error) throw r;
    return new Response(r.body ?? "", { status: r.status, headers: r.headers || { "content-type": "application/json" } });
  };
  fn.calls = calls;
  return fn;
}

test("fetchJson retries transient 5xx and edge 404, then succeeds", async () => {
  const f = fakeFetch([
    { status: 503, body: "unavailable" },
    { status: 404, body: "<html>edge not found</html>" },
    { status: 200, body: JSON.stringify(sample) },
  ]);
  const retries = [];
  const r = await fetchJson("https://api.test/v1/audit/example.com", { fetchFn: f, sleepFn: noSleep, onRetry: (m) => retries.push(m) });
  assert.equal(r.json.security_score, 72);
  assert.equal(f.calls.length, 3);
  assert.equal(retries.length, 2);
});

test("fetchJson does not retry a definitive 404 (domain_not_found)", async () => {
  const f = fakeFetch([{ status: 404, body: JSON.stringify({ success: false, error: { code: "domain_not_found", message: "NXDOMAIN" } }) }]);
  await assert.rejects(fetchJson("https://api.test/x", { fetchFn: f, sleepFn: noSleep }), /NXDOMAIN/);
  assert.equal(f.calls.length, 1);
});

test("fetchJson does not retry 400 client errors", async () => {
  const f = fakeFetch([{ status: 400, body: JSON.stringify({ success: false, error: { code: "ssrf_blocked", message: "blocked" } }) }]);
  await assert.rejects(fetchJson("https://api.test/x", { fetchFn: f, sleepFn: noSleep }), /HTTP 400/);
  assert.equal(f.calls.length, 1);
});

test("fetchJson retries network errors and gives up after retries", async () => {
  const f = fakeFetch([new Error("ECONNRESET"), new Error("ECONNRESET"), new Error("ECONNRESET")]);
  await assert.rejects(fetchJson("https://api.test/x", { fetchFn: f, sleepFn: noSleep, retries: 2 }), /Network error/);
  assert.equal(f.calls.length, 3);
});

test("fetchJson retries 429 honoring the retry budget", async () => {
  const f = fakeFetch([{ status: 429, body: "{}" }, { status: 200, body: JSON.stringify(sample) }]);
  const r = await fetchJson("https://api.test/x", { fetchFn: f, sleepFn: noSleep });
  assert.equal(r.status, 200);
});

// ---------- report ----------
test("buildReport renders all sections, escapes content and includes footer links", () => {
  const audit = extractAudit(sample);
  const md = buildReport({ cfg: cfgOf({ minScore: 80 }), audit, gates: evaluateGates(cfgOf({ minScore: 80 }), audit) });
  for (const s of ["Web Security Posture — example.com", "### 🧱 Security headers", "Certificate Transparency", "CAA, DNSSEC", "security.txt", "Findings (3)", "### 🚦 CI gates", "https://saas-audit-tools.minjae-nova.workers.dev", "https://rapidapi.com/user/minjaenova"]) {
    assert.ok(md.includes(s), `missing ${s}`);
  }
  assert.ok(md.includes("CI gate failed"));
  assert.ok(md.includes("❌ fail"));
  assert.ok(!md.includes("<script>"), "finding text must be HTML-escaped");
  assert.ok(md.includes("Critical \\| issue"), "pipes must be escaped in tables");
  assert.ok(md.indexOf("🟥 critical") < md.indexOf("🟧 high"), "findings sorted by severity");
});

test("buildReport renders an error state", () => {
  const md = buildReport({ cfg: cfgOf(), audit: null, gates: { passed: false, checks: [], failures: [] }, error: "HTTP 404" });
  assert.ok(md.includes("Audit failed"));
  assert.ok(md.includes("HTTP 404"));
});

test("buildComment starts with the sticky marker", () => {
  const audit = extractAudit(sample);
  const c = buildComment({ cfg: cfgOf(), audit, gates: evaluateGates(cfgOf(), audit) });
  assert.ok(c.startsWith(COMMENT_MARKER));
  assert.equal(COMMENT_MARKER, "<!-- web-security-posture-action -->");
});

// ---------- outputs & PR comments ----------
test("setOutput writes single-line and multiline values safely", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-"));
  const out = path.join(dir, "out.txt");
  setOutput("score", 81, { GITHUB_OUTPUT: out });
  setOutput("report-json", "{\n\"a\": 1\n}", { GITHUB_OUTPUT: out });
  const txt = fs.readFileSync(out, "utf8");
  assert.ok(txt.startsWith("score=81\n"));
  const m = txt.match(/report-json<<(\S+)\n([\s\S]*?)\n\1\n/);
  assert.ok(m);
  assert.equal(m[2], "{\n\"a\": 1\n}");
});

test("prNumberFromEvent only returns a number for pull_request events", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-"));
  const ev = path.join(dir, "event.json");
  fs.writeFileSync(ev, JSON.stringify({ pull_request: { number: 42 } }));
  assert.equal(prNumberFromEvent({ GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: ev }), 42);
  assert.equal(prNumberFromEvent({ GITHUB_EVENT_NAME: "push", GITHUB_EVENT_PATH: ev }), null);
});

test("upsertPrComment creates, then updates the sticky comment", async () => {
  const calls = [];
  let comments = [{ id: 1, body: "unrelated" }];
  const fetchFn = async (url, init) => {
    calls.push([init.method, url]);
    if (init.method === "GET") return new Response(JSON.stringify(comments), { status: 200 });
    if (init.method === "POST") { comments.push({ id: 2, body: JSON.parse(init.body).body }); return new Response(JSON.stringify({ id: 2 }), { status: 201 }); }
    if (init.method === "PATCH") return new Response(JSON.stringify({ id: 2 }), { status: 200 });
  };
  const args = { token: "t", repo: "o/r", prNumber: 7, body: COMMENT_MARKER + "\nhello", apiUrl: "https://gh.test", fetchFn };
  const r1 = await upsertPrComment(args);
  assert.equal(r1.action, "created");
  const r2 = await upsertPrComment(args);
  assert.equal(r2.action, "updated");
  assert.ok(calls.some(([m, u]) => m === "PATCH" && u.endsWith("/issues/comments/2")));
});

test("upsertPrComment reports permission errors without throwing", async () => {
  const fetchFn = async () => new Response("{}", { status: 403 });
  const r = await upsertPrComment({ token: "t", repo: "o/r", prNumber: 1, body: "x", apiUrl: "https://gh.test", fetchFn });
  assert.equal(r.ok, false);
  assert.match(r.reason, /403/);
});

// ---------- bundled action integration against a mock API ----------
function startMock(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

function runBundle(env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bundle], { env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

function ghEnv(dir) {
  const out = path.join(dir, "output.txt");
  const sum = path.join(dir, "summary.md");
  fs.writeFileSync(out, "");
  fs.writeFileSync(sum, "");
  return { GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum, out, sum };
}

function parseOutputs(file) {
  const txt = fs.readFileSync(file, "utf8");
  const res = {};
  const re = /^([^<=\n]+)(?:<<(\S+)\n([\s\S]*?)\n\2|=([^\n]*))\n/gm;
  let m;
  while ((m = re.exec(txt))) res[m[1]] = m[2] ? m[3] : m[4];
  return res;
}

test("bundle: mock API success writes outputs and summary; gate failure exits 1", async () => {
  let hits = 0;
  const server = await startMock((req, res) => {
    hits++;
    if (hits === 1) { res.writeHead(502); return res.end("bad gateway"); }
    assert.equal(req.url, "/v1/audit/example.com");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(sample));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const d1 = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-"));
    const e1 = ghEnv(d1);
    const r1 = await runBundle({ INPUT_DOMAIN: "https://example.com/", INPUT_API_URL: base, GITHUB_OUTPUT: e1.out, GITHUB_STEP_SUMMARY: e1.sum });
    assert.equal(r1.code, 0, r1.stdout + r1.stderr);
    assert.equal(hits, 2, "should retry the 502 once");
    const o = parseOutputs(e1.out);
    assert.equal(o.score, "72");
    assert.equal(o.grade, "B");
    assert.equal(o["critical-count"], "1");
    assert.equal(o["high-count"], "1");
    assert.equal(o["findings-count"], "3");
    assert.equal(JSON.parse(o["report-json"]).domain, "example.com");
    assert.ok(fs.readFileSync(e1.sum, "utf8").includes("Security headers"));

    const d2 = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-"));
    const e2 = ghEnv(d2);
    const r2 = await runBundle({ INPUT_DOMAIN: "example.com", INPUT_API_URL: base, INPUT_FAIL_ON_CRITICAL: "true", INPUT_MIN_GRADE: "A", GITHUB_OUTPUT: e2.out, GITHUB_STEP_SUMMARY: e2.sum });
    assert.equal(r2.code, 1);
    assert.match(r2.stdout, /gate failed/);
    assert.equal(parseOutputs(e2.out).score, "72", "outputs are still written when a gate fails");
  } finally {
    server.close();
  }
});

test("bundle: invalid input fails with an error annotation", async () => {
  const r = await runBundle({ INPUT_DOMAIN: "localhost", GITHUB_OUTPUT: "", GITHUB_STEP_SUMMARY: "" });
  assert.equal(r.code, 1);
  assert.match(r.stdout, /::error::/);
});

test("bundle: API error fails the job and writes an error summary", async () => {
  const server = await startMock((req, res) => {
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ success: false, error: { code: "domain_not_found", message: "Domain nope.example does not exist (NXDOMAIN)" } }));
  });
  try {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-"));
    const e = ghEnv(d);
    const r = await runBundle({ INPUT_DOMAIN: "nope.example.com", INPUT_API_URL: `http://127.0.0.1:${server.address().port}`, GITHUB_OUTPUT: e.out, GITHUB_STEP_SUMMARY: e.sum });
    assert.equal(r.code, 1);
    assert.match(r.stdout, /NXDOMAIN/);
    assert.ok(fs.readFileSync(e.sum, "utf8").includes("Audit failed"));
  } finally {
    server.close();
  }
});

test("bundle: posts a sticky PR comment when comment-pr is true", async () => {
  const posted = [];
  const gh = await startMock((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.method === "GET") { res.writeHead(200, { "content-type": "application/json" }); return res.end("[]"); }
      posted.push({ method: req.method, url: req.url, body: JSON.parse(body).body });
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify({ id: 9 }));
    });
  });
  const api = await startMock((req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(sample)); });
  try {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-"));
    const e = ghEnv(d);
    const ev = path.join(d, "event.json");
    fs.writeFileSync(ev, JSON.stringify({ pull_request: { number: 5 } }));
    const r = await runBundle({
      INPUT_DOMAIN: "example.com", INPUT_API_URL: `http://127.0.0.1:${api.address().port}`, INPUT_COMMENT_PR: "true", INPUT_GITHUB_TOKEN: "tok",
      GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: ev, GITHUB_REPOSITORY: "o/r", GITHUB_API_URL: `http://127.0.0.1:${gh.address().port}`,
      GITHUB_OUTPUT: e.out, GITHUB_STEP_SUMMARY: e.sum,
    });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].url, "/repos/o/r/issues/5/comments");
    assert.ok(posted[0].body.startsWith(COMMENT_MARKER));
  } finally {
    gh.close();
    api.close();
  }
});

// ---------- live smoke ----------
test("live: stripe.com via the bundled action", { skip: process.env.SKIP_LIVE === "1" ? "SKIP_LIVE=1" : false, timeout: 180000 }, async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-live-"));
  const e = ghEnv(d);
  const r = await runBundle({ INPUT_DOMAIN: "https://stripe.com/", GITHUB_OUTPUT: e.out, GITHUB_STEP_SUMMARY: e.sum });
  assert.equal(r.code, 0, r.stdout + r.stderr);
  const o = parseOutputs(e.out);
  const score = Number(o.score);
  assert.ok(Number.isFinite(score) && score >= 0 && score <= 100);
  assert.match(o.grade, /^(A\+|A|B|C|D|F)$/);
  assert.equal(JSON.parse(o["report-json"]).domain, "stripe.com");
  const sum = fs.readFileSync(e.sum, "utf8");
  assert.ok(sum.includes("stripe.com"));
  assert.ok(sum.includes("Security headers"));
  console.log(`LIVE stripe.com: score=${o.score} grade=${o.grade} critical=${o["critical-count"]} high=${o["high-count"]} findings=${o["findings-count"]}`);
});
