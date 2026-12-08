---
name: owasp-2025-scan
description: Run a strictly read-only OWASP Top 10:2025 security audit on any repository. Use when asked to scan a repo for OWASP Top 10 2025 risks, audit application security posture, map code weaknesses to A01-A10 controls, or produce a prioritized read-only security report.
---

Execute a strictly **read-only** OWASP Top 10:2025 audit against the target repository. Inspect, classify, verify evidence, and deliver both a structured Markdown remediation report and an interactive visual HTML dossier outside the target repo while keeping every file in the scanned repository unmodified.

## Operating Rules

- **Read-only invariant**: Read files, search code, and inspect configs or lockfiles only. Leave all files in the scanned repository untouched, and write generated Markdown and HTML reports outside the target repository unless the user explicitly asks to save a report there.
- **Evidence-grounded findings**: Cite exact `file:line` paths and observed symbol/config names for every `FAIL`, `PARTIAL`, and `PASS` finding. Mark runtime-only or infrastructure-side controls `NEEDS_RUNTIME_CHECK` when static files alone cannot confirm them.
- **Canonical tags**: Classify using only the 7 repo area tags (`client-web`, `client-mobile`, `backend-api`, `database-storage`, `auth-identity`, `infra-cicd`, `supply-chain-deps`), the 10 OWASP Top 10:2025 IDs (`A01:2025` through `A10:2025`), and the 3 `Exposure Tier` tags (`Production Runtime`, `Build/CI Tooling`, `Local Dev/Automation`) defined in [`references/00-area-matrix.md`](references/00-area-matrix.md).
- **Clean severity assignment**: Assign `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` to every `FAIL` and `PARTIAL` finding. Reserve `INFO` strictly for non-failing `NEEDS_RUNTIME_CHECK`, `PASS`, or `N/A` audit-trail notes.

## Step 1: Detect & Classify Repo Areas

Read [`references/00-area-matrix.md`](references/00-area-matrix.md) and inspect the target repository's directory tree, package manifests, entrypoints, database schemas, auth middleware, and CI/CD configs.

Build the **Repo Area Map** covering all 7 canonical areas:

| Area | Stack | Paths / Globs | Applicable OWASP 2025 IDs |
| --- | --- | --- | --- |
| `client-web` | `<detected framework or ->` | `<exact globs or ->` | `<populated in Step 2 or Not Present>` |
| `client-mobile` | `<...>` | `<...>` | `<...>` |
| `backend-api` | `<...>` | `<...>` | `<...>` |
| `database-storage` | `<...>` | `<...>` | `<...>` |
| `auth-identity` | `<...>` | `<...>` | `<...>` |
| `infra-cicd` | `<...>` | `<...>` | `<...>` |
| `supply-chain-deps` | `<...>` | `<...>` | `<...>` |

- Mark any area with no matching code or config in the target repo as `Not Present`.
- **Completion criterion**: Every one of the 7 canonical areas is classified as either a detected area with concrete paths/globs or `Not Present`.

## Step 2: Classify Applicable OWASP Top 10:2025 Items

Using the 10x7 applicability matrix in [`references/00-area-matrix.md`](references/00-area-matrix.md), map `A01:2025` through `A10:2025` to each detected repo area:

- Include every category marked `Primary` or `Secondary` for a detected area, and omit `N/A` categories and `Not Present` areas.
- Resolve the exact reference file path (`references/A01-broken-access-control.md` through `references/A10-mishandling-of-exceptional-conditions.md`) for each assigned ID and record the list in the Repo Area Map.
- **Completion criterion**: Every detected area has an explicit list of assigned `A0x:2025` IDs and matching `references/A0x-*.md` paths.

## Step 3: Parallel Per-Area Read-Only Subagent Scan

Spawn **one read-only subagent per detected repo area in parallel** (fall back to sequential per-area passes only when subagent dispatch is unavailable).

Pass this self-contained brief and exact micro-template to each area subagent:

```text
Area: <area-tag>
Scoped Paths / Globs: <exact paths from Step 1>
Assigned References: <exact references/A0x-*.md paths from Step 2>
Calibration & Ownership: references/00-area-matrix.md (Sections 3-6)
Mode: STRICTLY READ-ONLY. Read and search files only; leave all repo files untouched.

Task:
1. Read references/00-area-matrix.md (Sections 3-6: Focus Notes, Exposure Tiers, Canonical Owner Area, Severity Calibration) and every assigned references/A0x-*.md file.
2. Inspect the scoped paths and answer EVERY diagnostic question (A0x-Q01..Qnn) relevant to <area-tag>.
3. Follow Severity Calibration: assign CRITICAL, HIGH, MEDIUM, or LOW to every FAIL/PARTIAL item (reserve INFO strictly for non-failing NEEDS_RUNTIME_CHECK, PASS, or N/A) and group purely hygienic or boilerplate gaps as LOW.
4. Emit your findings using this exact markdown micro-template per category:

### A0x:2025 <Official Category Title>
Summary: <N> FAIL, <N> PARTIAL, <N> PASS, <N> NEEDS_RUNTIME_CHECK, <N> N/A | Severities: <N> CRITICAL, <N> HIGH, <N> MEDIUM, <N> LOW, <N> INFO
- **A0x-Qnn** | Status: <FAIL | PARTIAL | PASS | NEEDS_RUNTIME_CHECK | N/A> | Severity: <CRITICAL | HIGH | MEDIUM | LOW | INFO> | Exposure Tier: <Production Runtime | Build/CI Tooling | Local Dev/Automation>
  - Question: <verbatim question text from references/A0x-*.md>
  - Evidence: <exact file:line references and observed symbol/config details, or checked scope rationale for PASS/N/A>
  - Impact: <concrete risk in this repo context, or N/A for PASS/N/A>
  - Official Fixes: <matching A0x-Pnn IDs from How to Prevent for every FAIL, PARTIAL, or NEEDS_RUNTIME_CHECK, or None for PASS/N/A>

5. Count Check (required before posting done): verify that your Summary status and severity totals match your actual entries 100%, and flag cross-area boundaries for Step 4 reconciliation.
```

- Apply the Exposure Tiers and Severity Calibration tables in [`references/00-area-matrix.md`](references/00-area-matrix.md) consistently across all areas.
- **Completion criterion**: 100% of applicable diagnostic questions (`A0x-Q01..Qnn`) answered in the exact micro-template for every detected area, with verified status/severity counts and verified `file:line` paths.

## Step 4: Consolidate & Classify Prevention Fixes into Final Report

Read [`references/report-template.md`](references/report-template.md) and Section 5 of [`references/00-area-matrix.md`](references/00-area-matrix.md), then merge all area subagent outputs into the exact report schema:

`OWASP Top 10:2025 Item -> Repo Area -> Diagnostic Questions & Issues -> Classified Official Fixes to Apply`

Run these consolidation checks before emitting the final report:

- **Cross-area runtime check resolution**: Using the Canonical Owner Area table in [`references/00-area-matrix.md`](references/00-area-matrix.md), when a canonical owner area already verified a shared check (`FAIL`, `PARTIAL`, or `PASS`), convert peer areas' `NEEDS_RUNTIME_CHECK` entries for that same scope to `Resolved by <owner-area>` in the Compact Audit Trail and exclude them from Scorecard `Runtime Check` counts and Section 4.
- **Scorecard arithmetic reconciliation**: Verify all 10 categories (`A01:2025` through `A10:2025`) appear in Section 1, every `FAIL`/`PARTIAL` finding carries `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` severity, and `Critical + High + Medium + Low + Runtime Check` equals the exact count of Section 3 triggered items with zero orphaned `INFO` failures.
- **Exposure Tier & evidence**: Include `Exposure Tier` (`Production Runtime`, `Build/CI Tooling`, or `Local Dev/Automation`) on every Section 3 triggered finding and every Section 4 Prioritized Fix Backlog row, pairing `file:line` evidence with classified `A0x-Pnn` controls and ordering `Production Runtime` first within each severity tier (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW` -> `NEEDS_RUNTIME_CHECK`).
- **Audit trail & read-only check**: Record every `PASS`, `N/A`, and `Resolved by <owner-area>` question in the Compact Audit Trail and confirm `git status` in the scanned repository is unchanged.

- **Completion criterion**: Consolidated Markdown report matching `references/report-template.md` assembled with 100% of detected areas, 100% of evaluated diagnostic questions, and reconciled Scorecard totals.

## Step 5: Render Visual HTML Report & Open for Review

- Save the consolidated Markdown report outside the scanned repository (for example `/tmp/owasp-2025-<repo>.md` or your session artifact/scratch directory), unless the user explicitly asks to save it inside the target repo.
- Run the bundled zero-dependency renderer (resolved relative to this skill's directory) to write the HTML dossier outside the scanned repository:

```bash
node scripts/render_report_html.mjs <report.md> <report.html>
```

- Confirm `<report.html>` renders cleanly (dark-first with light/dark toggle, severity composition bar, OWASP A01-A10 stacked bar chart, Exposure Tier bars, 7-area repo map, interactive severity/area/exposure-tier filters, structured What/Where/Why/How-to-Prevent cards with click-to-copy `file:line` chips and direct links to `https://top10.owasp.org/2025/<slug>/#how-to-prevent`).
- Open `<report.html>` in the user's browser for visual inspection (on macOS, prefer Brave or the default browser via `open` or AppleScript) and confirm `git status` in the scanned repository is unchanged.
- **Completion criterion**: Both the Markdown report and interactive HTML report exist outside the target repo, HTML report opened for the user, zero files modified in the scanned repository.
