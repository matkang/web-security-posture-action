// Web Security Posture — Markdown report builders.
"use strict";
import { ACTION_VERSION, COMMENT_MARKER, LINKS } from "./core.mjs";

const esc = (s) =>
  String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();

const code = (s, max = 90) => {
  let v = String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/`/g, "'").trim();
  if (v.length > max) v = v.slice(0, max - 1) + "…";
  return v ? "`" + v + "`" : "—";
};

const yn = (b, yes = "✅ yes", no = "❌ no") => (b === true ? yes : b === false ? no : "— unknown");
const day = (iso) => (iso ? String(iso).slice(0, 10) : "—");

export function gradeBadge(grade) {
  const g = String(grade || "?").toUpperCase();
  const icon = g.startsWith("A") ? "🟢" : g.startsWith("B") ? "🟢" : g.startsWith("C") ? "🟡" : g.startsWith("D") ? "🟠" : "🔴";
  return `${icon} **${esc(g)}**`;
}

function headerRows(sh) {
  const rows = [];
  const h = sh || {};
  const hsts = h.strict_transport_security || {};
  rows.push([
    "Strict-Transport-Security",
    hsts.present ? (hsts.valid === false ? "⚠️ present (weak)" : "✅ present") : "❌ missing",
    hsts.present
      ? `max-age ${hsts.max_age ?? "?"}${hsts.include_subdomains ? ", includeSubDomains" : ""}${hsts.preload ? ", preload" : ""}`
      : "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`",
  ]);
  const csp = h.content_security_policy || {};
  let cspStatus = "❌ missing";
  if (csp.present) cspStatus = csp.unsafe_inline || csp.unsafe_eval || csp.wildcard ? "⚠️ present (permissive)" : "✅ present";
  else if (csp.report_only_present) cspStatus = "⚠️ report-only";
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
    xfo.protected ? "✅ protected" : xfo.present ? "⚠️ present (invalid)" : "❌ missing",
    xfo.present ? code(xfo.raw, 60) + (xfo.superseded_by_csp_frame_ancestors ? " (CSP frame-ancestors set)" : "") : "Prevent clickjacking with CSP `frame-ancestors` or `X-Frame-Options`",
  ]);
  const xcto = h.x_content_type_options || {};
  rows.push(["X-Content-Type-Options", xcto.nosniff ? "✅ nosniff" : xcto.present ? "⚠️ present (not nosniff)" : "❌ missing", xcto.present ? code(xcto.raw, 40) : "Add `X-Content-Type-Options: nosniff`"]);
  const rp = h.referrer_policy || {};
  const rpIcon = !rp.present ? "❌ missing" : rp.classification === "weak" ? "⚠️ weak" : rp.classification === "moderate" ? "🟡 moderate" : "✅ " + esc(rp.classification || "set");
  rows.push(["Referrer-Policy", rpIcon, rp.present ? code(rp.effective || rp.raw, 60) : "Add `Referrer-Policy: strict-origin-when-cross-origin`"]);
  const pp = h.permissions_policy || {};
  rows.push(["Permissions-Policy", pp.present ? "✅ present" : "❌ missing", pp.present ? code(pp.raw, 70) : "Disable unused browser features (camera, microphone, geolocation)"]);
  const coop = h.cross_origin_opener_policy || {};
  rows.push(["Cross-Origin-Opener-Policy", coop.present ? (coop.isolating ? "✅ isolating" : "🟡 " + esc(coop.value || "present")) : "➖ not set", coop.present ? code(coop.raw, 60) : "Optional: `same-origin` isolates the browsing context"]);
  const coep = h.cross_origin_embedder_policy || {};
  rows.push(["Cross-Origin-Embedder-Policy", coep.present ? "✅ " + esc(coep.value || "present") : "➖ not set", coep.present ? code(coep.raw, 60) : "Only needed for cross-origin isolation"]);
  const corp = h.cross_origin_resource_policy || {};
  rows.push(["Cross-Origin-Resource-Policy", corp.present ? "✅ " + esc(corp.value || "present") : "➖ not set", corp.present ? code(corp.raw, 60) : "Optional: `same-origin` / `same-site` for sensitive resources"]);
  return rows;
}

const SEV_ICON = { critical: "🟥 critical", high: "🟧 high", medium: "🟨 medium", low: "🟦 low", info: "⬜ info" };

export function buildReport({ cfg, audit, gates, error = "", compact = false }) {
  const L = [];
  const domain = (audit && audit.domain) || cfg.domain;
  L.push(`## 🛡️ Web Security Posture — ${esc(domain)}`, "");

  if (error || !audit) {
    L.push(`> ❌ **Audit failed:** ${esc(error || "no audit result")}`, "");
    L.push("---", footer());
    return L.join("\n") + "\n";
  }

  const c = audit.counts;
  const raw = audit.raw || {};
  L.push("| Overall score | Grade | Headers score | Critical | High | Medium | Low | Info |", "|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|");
  L.push(
    `| **${audit.score}/100** | ${gradeBadge(audit.grade)} | ${audit.headersScore ?? "—"}/100${audit.headersGrade ? " (" + esc(audit.headersGrade) + ")" : ""} | ${c.critical ? "🟥 " : ""}${c.critical} | ${c.high ? "🟧 " : ""}${c.high} | ${c.medium} | ${c.low} | ${c.info} |`,
    "",
  );
  L.push(gates.passed ? "> ✅ **All configured CI gates passed.**" : `> ❌ **CI gate failed:** ${gates.failures.map(esc).join("; ")}`, "");

  // Transport
  const rc = raw.redirect_chain || {};
  const https = raw.https || {};
  L.push("### 🔒 Transport & HTTPS", "", "| Check | Status | Detail |", "|---|---|---|");
  L.push(`| HTTPS reachable | ${yn(https.reachable)} | ${https.status ? "HTTP " + esc(https.status) + " at " : ""}${esc(https.final_url || https.url || "")}${https.error ? " (" + esc(typeof https.error === "string" ? https.error : https.error.message || "error") + ")" : ""} |`);
  L.push(`| HTTP → HTTPS redirect | ${rc.https_enforced ? "✅ enforced" : rc.upgrades_to_https ? "🟡 upgrades" : "❌ not enforced"} | ${rc.http_status ? "HTTP " + esc(rc.http_status) : ""}${rc.final_url ? " → " + esc(rc.final_url) : ""}${rc.permanent_redirect ? " (permanent)" : ""} |`);
  if (https.downgraded_to_http) L.push("| HTTPS downgrade | ❌ downgraded to HTTP | HTTPS requests end on plain HTTP |");
  const cors = raw.cors || {};
  if (cors.status) L.push(`| CORS policy | ${cors.misconfigured ? "❌ misconfigured" : "✅ " + esc(cors.status)} | ${cors.allow_origin ? "Access-Control-Allow-Origin: " + code(cors.allow_origin, 50) : "no cross-origin sharing detected"} |`);
  L.push("");

  // Headers
  L.push("### 🧱 Security headers", "", "| Header | Status | Value / note |", "|---|---|---|");
  for (const [a, b, d] of headerRows(raw.security_headers)) L.push(`| ${a} | ${b} | ${d} |`);
  const ck = raw.cookies || {};
  if (ck.count !== undefined) {
    const issues = [];
    if (Array.isArray(ck.missing_secure) && ck.missing_secure.length) issues.push(`${ck.missing_secure.length} missing Secure`);
    if (Array.isArray(ck.missing_httponly) && ck.missing_httponly.length) issues.push(`${ck.missing_httponly.length} missing HttpOnly`);
    if (Array.isArray(ck.missing_samesite) && ck.missing_samesite.length) issues.push(`${ck.missing_samesite.length} missing SameSite`);
    L.push(`| Cookies (${ck.count}) | ${ck.count === 0 ? "➖ none set" : issues.length ? "⚠️ " + issues.join(", ") : "✅ flags OK"} | ${ck.count ? "attributes only; values are never returned" : ""} |`);
  }
  const leak = raw.information_leakage || {};
  if (leak.server !== undefined || leak.x_powered_by !== undefined) {
    const leaked = [leak.server ? "Server: " + leak.server : "", leak.x_powered_by ? "X-Powered-By: " + leak.x_powered_by : ""].filter(Boolean).join(", ");
    L.push(`| Technology disclosure | ${leak.leaks_version ? "⚠️ version exposed" : leak.leaks_technology ? "🟡 technology exposed" : "✅ minimal"} | ${esc(leaked) || "no Server / X-Powered-By banner"} |`);
  }
  L.push("");

  // TLS / CT
  const ct = raw.certificate_transparency || {};
  L.push("### 📜 TLS certificates (Certificate Transparency)", "", "| Check | Value |", "|---|---|");
  if (!ct.ct_status || ct.ct_status !== "ok") {
    L.push(`| CT log lookup | ⚠️ ${esc(ct.ct_status || "unavailable")} |`);
  } else {
    const lc = ct.latest_certificate || {};
    L.push(`| Logged certificates | ${esc(ct.total_logged_certificates ?? "—")} total, ${esc(ct.active_certificates ?? "—")} currently active |`);
    L.push(`| Latest certificate | ${esc(lc.common_name || "—")}${lc.not_after ? " (valid until " + day(lc.not_after) + ")" : ""} |`);
    L.push(`| Latest issuer | ${esc(ct.latest_issuer || lc.issuer || "—")} |`);
    const dLeft = ct.days_until_nearest_expiry;
    const dLatest = ct.days_until_latest_active_expiry;
    L.push(`| Nearest active expiry | ${day(ct.nearest_active_expiry)}${dLeft !== undefined && dLeft !== null ? ` (${esc(dLeft)} days)` : ""} |`);
    L.push(`| Latest active expiry | ${day(ct.latest_active_expiry)}${dLatest !== undefined && dLatest !== null ? ` (${esc(dLatest)} days)` : ""}${typeof dLatest === "number" && dLatest < 14 ? " ⚠️ renew soon" : ""} |`);
    L.push(`| Wildcard certificate | ${ct.active_wildcard_present ? "yes (active)" : ct.wildcard_present ? "yes (logged)" : "no"} |`);
  }
  L.push("");

  // DNS
  const dns = raw.dns || {};
  const caa = dns.caa || {};
  const dnssec = dns.dnssec || {};
  const dmarc = dns.dmarc || {};
  L.push("### 🌐 DNS: CAA, DNSSEC & DMARC", "", "| Check | Status | Detail |", "|---|---|---|");
  L.push(
    `| CAA records | ${caa.configured ? "✅ configured" : "❌ none"} | ${caa.configured ? "authorized CAs: " + esc((caa.authorized_cas || []).join(", ") || "none (issuance restricted)") + (caa.inherited_from ? " (inherited from " + esc(caa.inherited_from) + ")" : "") : "any CA may issue certificates for this domain"} |`,
  );
  L.push(`| DNSSEC | ${dnssec.enabled ? (dnssec.validated ? "✅ enabled & validated" : "🟡 enabled (not validated)") : "❌ not enabled"} | ${esc(dnssec.checked_name || domain)} |`);
  L.push(`| DMARC | ${dmarc.present ? (["reject", "quarantine"].includes(String(dmarc.policy)) ? "✅" : "⚠️") + " p=" + esc(dmarc.policy || "?") : "❌ missing"} | ${dmarc.present ? code(dmarc.record, 90) : "add a DMARC record to protect against email spoofing"} |`);
  L.push("");

  // security.txt
  const st = raw.security_txt || {};
  L.push("### 📄 security.txt (RFC 9116)", "", "| Check | Value |", "|---|---|");
  L.push(`| Present | ${st.present ? "✅ yes" : "❌ no"} |`);
  if (st.present) {
    L.push(`| Valid | ${st.valid ? "✅ yes" : "⚠️ no"}${Array.isArray(st.issues) && st.issues.length ? " — " + esc(st.issues.join(", ")) : ""} |`);
    L.push(`| Location | ${esc(st.final_url || st.url || "")}${st.served_over_https === false ? " (not HTTPS)" : ""} |`);
    L.push(`| Contact | ${Array.isArray(st.contact) && st.contact.length ? esc(st.contact.join(", ")) : "— missing"} |`);
    L.push(`| Expires | ${day(st.expires_iso || st.expires)}${st.expired ? " ❌ expired" : st.days_until_expiry !== undefined && st.days_until_expiry !== null ? ` (${esc(st.days_until_expiry)} days left)` : ""} |`);
    L.push(`| Signed | ${st.signed ? "yes" : "no"} |`);
  } else {
    L.push("| Recommendation | Publish `/.well-known/security.txt` with `Contact` and `Expires` so researchers can report vulnerabilities |");
  }
  L.push("");

  // Findings
  L.push(`### 🔎 Findings (${audit.findingsCount}), prioritized`, "");
  if (!audit.findings.length) {
    L.push("No findings — excellent posture. 🎉", "");
  } else {
    L.push("| # | Severity | Category | Finding | Recommendation |", "|---:|---|---|---|---|");
    const limit = compact ? 10 : 30;
    audit.findings.slice(0, limit).forEach((f, i) => {
      const sev = String(f.severity || "info").toLowerCase();
      L.push(`| ${i + 1} | ${SEV_ICON[sev] || esc(sev)} | ${esc(f.category || "")} | ${esc(f.message || f.check || "")} | ${esc(f.recommendation || "")} |`);
    });
    if (audit.findings.length > limit) L.push(`| | | | … ${audit.findings.length - limit} more in the \`report-json\` output | |`);
    L.push("");
  }

  // Gates
  L.push("### 🚦 CI gates", "", "| Gate | Requirement | Actual | Result |", "|---|---|---|---|");
  for (const g of gates.checks) {
    L.push(`| ${esc(g.name)} | ${esc(g.requirement)} | ${esc(g.actual)} | ${!g.enforced ? "➖ skipped" : g.ok ? "✅ pass" : "❌ fail"} |`);
  }
  L.push("");
  L.push("---", footer());
  return L.join("\n") + "\n";
}

function footer() {
  return `<sub>🛡️ Powered by the <a href="${LINKS.tool}">Web Security Audit tool</a> · API access on <a href="${LINKS.rapidProfile}">RapidAPI (minjaenova)</a> · <a href="${LINKS.repo}">web-security-posture-action</a> v${ACTION_VERSION}</sub>`;
}

export function buildComment(args) {
  return COMMENT_MARKER + "\n" + buildReport({ ...args, compact: true });
}
