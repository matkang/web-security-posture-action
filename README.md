# Web Security Posture — GitHub Action

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fail CI when your production site's **security posture regresses**: missing or weakened security headers, HTTPS not enforced, expiring certificates, missing CAA/DNSSEC, or an absent `security.txt`. Every run writes a clear Markdown report to the job summary and, optionally, a sticky pull request comment.

```yaml
- uses: matkang/web-security-posture-action@v1
  with:
    domain: stripe.com
```

## What is checked

| Area | Checks |
|---|---|
| Transport | HTTPS reachability, HTTP → HTTPS redirect enforcement, HTTPS downgrades, CORS misconfiguration |
| Security headers | Strict-Transport-Security, Content-Security-Policy, X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP / COEP / CORP |
| Cookies & disclosure | Secure / HttpOnly / SameSite flags, `Server` / `X-Powered-By` version leakage |
| TLS / Certificate Transparency | Logged and active certificates, latest issuer, nearest and latest expiry, wildcard certificates |
| DNS | CAA authorized CAs, DNSSEC, DMARC policy |
| Disclosure | `security.txt` (RFC 9116) presence, validity, contact and expiry |
| Result | 0–100 `security_score`, letter grade (A+, A, B, C, D, F), prioritized findings with recommendations |

## Usage

### Pull request gate with sticky comment

```yaml
name: Web security posture
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write   # only needed for the sticky PR comment

jobs:
  posture:
    runs-on: ubuntu-latest
    steps:
      - uses: matkang/web-security-posture-action@v1
        with:
          domain: example.com
          min-score: 70
          min-grade: B
          fail-on-critical: true
          comment-pr: true
```

### Weekly posture watch (scheduled)

```yaml
name: Weekly web security posture
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  posture:
    runs-on: ubuntu-latest
    steps:
      - uses: matkang/web-security-posture-action@v1
        with:
          domain: https://example.com
          min-grade: B
```

### Use the outputs in later steps

```yaml
      - id: posture
        uses: matkang/web-security-posture-action@v1
        with:
          domain: example.com
      - run: echo "score=${{ steps.posture.outputs.score }} grade=${{ steps.posture.outputs.grade }} critical=${{ steps.posture.outputs.critical-count }}"
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `domain` | yes | — | Domain or URL to audit, e.g. `stripe.com` or `https://example.com/path`. Scheme, path, port and trailing dot are stripped. |
| `min-score` | no | `0` | Fail the job if the security score (0–100) is below this value. `0` disables the gate. |
| `min-grade` | no | `''` | Fail the job if the grade is worse than this grade (`A+`, `A`, `B`, `C`, `D`, `F`). |
| `fail-on-critical` | no | `false` | Fail the job if any critical finding is reported. |
| `comment-pr` | no | `false` | Post or update one sticky PR comment (marker `<!-- web-security-posture-action -->`) on `pull_request` events. |
| `github-token` | no | `${{ github.token }}` | Token for the PR comment. Needs `pull-requests: write`. A missing permission only produces a warning. |
| `api-url` | no | `https://web-security-audit-api.minjae-nova.workers.dev` | Base URL of the audit API. |

## Outputs

| Output | Description |
|---|---|
| `score` | Overall security posture score, 0–100 |
| `grade` | Letter grade (`A+`, `A`, `B`, `C`, `D`, `F`) |
| `critical-count` | Number of critical findings |
| `high-count` | Number of high-severity findings |
| `findings-count` | Total number of findings |
| `report-json` | Full audit report as JSON |

When a gate fails, the outputs are still written so later steps can inspect them.

## Job summary

Each run writes a Markdown report to the GitHub Step Summary: overall score and grade with finding counts by severity, transport and HTTPS enforcement, a security-header breakdown, cookie flags, TLS / Certificate Transparency status, CAA / DNSSEC / DMARC, `security.txt`, prioritized findings with recommendations, and the CI gate results.

## Reliability

Transient network errors, HTTP 429, 5xx and edge 404 responses are retried with backoff (up to 3 retries). A 404 that the API returns because the domain does not exist (`domain_not_found`) is reported immediately.

## Data and privacy

The action sends only the `domain` value to the audit API over HTTPS. It does not read repository contents. This is a passive, external posture check of publicly served responses and DNS records; it is not a penetration test.

## Related

- [Web Security Audit tool](https://saas-audit-tools.minjae-nova.workers.dev)
- [minjaenova APIs on RapidAPI](https://rapidapi.com/user/minjaenova)
- [GEO & Domain Security Audit action](https://github.com/matkang/geo-domain-audit-action)

## Development

```bash
npm install
npm test        # builds dist/action.cjs, runs unit + mock integration tests + live stripe.com smoke
```

Set `SKIP_LIVE=1` to skip the live network smoke test. `dist/action.cjs` is a self-contained bundle, so runners never run `npm install`.

## License

[MIT](LICENSE)
