# OWASP Top 10:2025 Read-Only Audit Report Template

Use this exact schema in **Step 4** of [`SKILL.md`](../SKILL.md) to consolidate all parallel area subagent outputs. Preserve the hierarchy: `OWASP Top 10:2025 Item -> Repo Area -> Diagnostic Questions & Issues -> Classified Official Fixes to Apply`.

---

```markdown
# OWASP Top 10:2025 Security Audit Report

- **Repository**: `<repo-name-or-path>`
- **Branch / Commit**: `<branch @ short-sha>`
- **Scan Date**: `<YYYY-MM-DD>`
- **Scanner Mode**: `Read-Only (0 files modified)`
- **Baseline**: `OWASP Top 10:2025 (https://top10.owasp.org/2025/)`

## 1. Executive Summary & Top 10:2025 Scorecard

<2-4 concise sentences summarizing overall posture, highest-risk `Production Runtime` findings, and remaining runtime checks needed.>

| OWASP ID | Category | Status | Critical | High | Medium | Low | Runtime Check | Applicable Areas |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `A01:2025` | Broken Access Control | `<FAIL / PARTIAL / PASS / N/A>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A02:2025` | Security Misconfiguration | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A03:2025` | Software Supply Chain Failures | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A04:2025` | Cryptographic Failures | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A05:2025` | Injection | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A06:2025` | Insecure Design | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A07:2025` | Authentication Failures | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A08:2025` | Software or Data Integrity Failures | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A09:2025` | Security Logging & Alerting Failures | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |
| `A10:2025` | Mishandling of Exceptional Conditions | `<...>` | 0 | 0 | 0 | 0 | 0 | `<areas>` |

Scorecard rule: Every `FAIL` and `PARTIAL` finding carries `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` severity (`INFO` is reserved strictly for non-failing `NEEDS_RUNTIME_CHECK`, `PASS`, or `N/A` audit-trail notes), so `Critical + High + Medium + Low + Runtime Check` reconciles 100% with Section 3 triggered items.

## 2. Detected Repo Areas

| Repo Area | Status | Stack / Tech | Scanned Paths / Globs | Assigned OWASP 2025 IDs |
| --- | --- | --- | --- | --- |
| `client-web` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |
| `client-mobile` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |
| `backend-api` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |
| `database-storage` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |
| `auth-identity` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |
| `infra-cicd` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |
| `supply-chain-deps` | `<Present / Not Present>` | `<stack or ->` | `<globs or ->` | `<A01..A10 or ->` |

## 3. Detailed Findings (By OWASP Top 10:2025 -> Repo Area)

<!-- Repeat this section block for each category A01:2025 through A10:2025 -->

### A01:2025 Broken Access Control
Source: `https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/`

<!-- Repeat per applicable detected Repo Area -->
#### Area: `<repo-area>`

##### Triggered Diagnostic Questions & Issues (`FAIL` / `PARTIAL` / `NEEDS_RUNTIME_CHECK`)
- **`A01-Q01`** | **Status**: `<FAIL | PARTIAL | NEEDS_RUNTIME_CHECK>` | **Severity**: `<CRITICAL | HIGH | MEDIUM | LOW | INFO (NEEDS_RUNTIME_CHECK only)>` | **Exposure Tier**: `<Production Runtime | Build/CI Tooling | Local Dev/Automation>`
  - **Question**: `<verbatim question text from references/A01-*.md>`
  - **Evidence**: `path/to/file.ext:12-28` - `<concise factual observation of vulnerable or unverified code/config>`
  - **Impact**: `<concrete risk in this repo context>`

##### Classified Official Fixes to Apply
- **`A01-P01`** (Addresses `A01-Q01`): `<official OWASP How to Prevent guidance + concrete repo-specific target>`

##### Compact Audit Trail (`PASS` / `N/A` / `Resolved by <owner-area>`)
| Question ID | Status | Checked Scope / Rationale |
| --- | --- | --- |
| `A01-Q02` | `PASS` | `src/middleware/auth.ts:14-42` |
| `A01-Q05` | `N/A` | No XML/CORS feature used in this area |
| `A03-Q02` | `Resolved by supply-chain-deps` | Lockfile CVEs verified in `supply-chain-deps` (peer `NEEDS_RUNTIME_CHECK` resolved) |

---

<!-- Repeat for A02:2025 through A10:2025 using exact official titles and URLs:
- A02:2025 Security Misconfiguration (https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/)
- A03:2025 Software Supply Chain Failures (https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/)
- A04:2025 Cryptographic Failures (https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/)
- A05:2025 Injection (https://top10.owasp.org/2025/A05_2025-Injection/)
- A06:2025 Insecure Design (https://top10.owasp.org/2025/A06_2025-Insecure_Design/)
- A07:2025 Authentication Failures (https://top10.owasp.org/2025/A07_2025-Authentication_Failures/)
- A08:2025 Software or Data Integrity Failures (https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/)
- A09:2025 Security Logging & Alerting Failures (https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/)
- A10:2025 Mishandling of Exceptional Conditions (https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/)
-->

## 4. Prioritized Fix Backlog (Read-Only Handoff)

Ordered by `CRITICAL -> HIGH -> MEDIUM -> LOW -> NEEDS_RUNTIME_CHECK` (prioritizing `Production Runtime` over `Build/CI Tooling` and `Local Dev/Automation` within each severity). No repository files were modified during this audit.

| Priority | Severity | Exposure Tier | OWASP ID | Repo Area | Question ID | Official Control ID(s) | Target File(s) | Recommended Action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `P0` | `CRITICAL` | `Production Runtime` | `A01:2025` | `backend-api` | `A01-Q01` | `A01-P01`, `A01-P04` | `src/routes/orders.ts:45` | `<concise action>` |
| `P1` | `HIGH` | `Build/CI Tooling` | `<...>` | `<...>` | `<...>` | `<...>` | `<...>` | `<...>` |
```
