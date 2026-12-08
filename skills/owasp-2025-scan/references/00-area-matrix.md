# Repo Area Detection & OWASP Top 10:2025 Applicability Matrix

Use this matrix in **Step 1** and **Step 2** of [`SKILL.md`](../SKILL.md) to classify any repository into the 7 canonical repo areas and assign the exact OWASP Top 10:2025 reference checklists.

## 1. Repo Area Detection Signals

Inspect root manifests, directories, and configuration files to classify each of the 7 canonical areas. Mark an area `Not Present` when none of its signals exist in the repository.

| Area Tag | Primary Detection Signals (Files, Manifests, Globs) | Typical Scope |
| --- | --- | --- |
| `client-web` | `package.json` with web frameworks (`react`, `next`, `vite`, `vue`, `nuxt`, `@angular/core`, `svelte`, `astro`), `index.html`, `src/pages/**`, `src/app/**`, `app/**/page.*`, `components/**`, `public/**`, `next.config.*`, `vite.config.*`, `vercel.json`, `netlify.toml` | Browser UI, DOM sinks, CSP/CORS client config, client routing, Web Storage, CDN scripts |
| `client-mobile` | `pubspec.yaml` (Flutter), `ios/*.xcodeproj`, `ios/Podfile`, `ios/**/Info.plist`, `android/app/build.gradle*`, `android/**/AndroidManifest.xml`, `app.json` / `app.config.*` (Expo/RN), `capacitor.config.*` | Mobile app bundles, deep links, WebViews, ATS/network security config, Keychain/Keystore, local SQLite/storage |
| `backend-api` | Server entrypoints and manifests: `pyproject.toml`, `requirements.txt`, `manage.py`, `app.py`, `main.py`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle*`, `Gemfile`, `composer.json`, `server.*`, `routes/**`, `controllers/**`, `handlers/**`, `api/**`, `middleware/**`, `openapi.*`, `*.graphql`, `*.proto` | HTTP/gRPC/GraphQL endpoints, business logic, input validation, middleware, outbound HTTP clients, error handlers |
| `database-storage` | `prisma/schema.prisma`, `drizzle/**`, `migrations/**`, `alembic/**`, `supabase/**`, `*.sql`, `models/**`, `repositories/**`, `firestore.rules`, `storage.rules`, S3/GCS/MinIO/Azure Blob clients, Redis/cache clients | SQL/NoSQL queries, ORM usage, RLS/ACLs, schema constraints, bucket policies, encryption at rest, transactions |
| `auth-identity` | `auth/**`, `session/**`, `jwt*`, `oauth*`, `oidc*`, `saml*`, `middleware/auth*`, `guards/**`, `policies/**`, libraries (`passport`, `next-auth`, `@auth/*`, `clerk`, `auth0`, `firebase-admin`, `pyjwt`, `python-jose`, `devise`, `spring-security`) | Login/MFA, password hashing, token issuance/verification, RBAC/ABAC checks, session lifecycle, recovery flows |
| `infra-cicd` | `.github/workflows/**`, `.gitlab-ci.yml`, `Jenkinsfile`, `Dockerfile*`, `docker-compose*.yml`, `k8s/**`, `helm/**`, `terraform/**`, `*.tf`, `nginx.conf`, `Caddyfile`, `traefik*`, `fly.toml`, `render.yaml`, `cloudbuild.yaml`, `.env.example` | CI/CD pipelines, container hardening, TLS/reverse proxy headers, IaC/cloud IAM, log aggregation, environment parity |
| `supply-chain-deps` | Lockfiles and dependency governance: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lockb`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.sum`, `Podfile.lock`, `pubspec.lock`, `Gemfile.lock`, `.npmrc`, `.pip.conf`, `renovate.json`, `.github/dependabot.yml`, `sbom*.json`, `.gitmodules` | Dependency pinning, lockfile integrity, SBOMs, registry trust, transitive CVEs, third-party scripts/binaries |

## 2. OWASP Top 10:2025 Applicability Matrix (10x7)

Legend:
- `Primary`: Core risk area; evaluate every diagnostic question relevant to this area in full depth.
- `Secondary`: Supporting/boundary risk area; evaluate questions touching client/boundary/config interaction with this area.
- `N/A`: Outside this area's responsibility; skip during this area's subagent scan.

Both `Primary` and `Secondary` assignments must be included in each detected area's Step 3 subagent brief.

| OWASP Top 10:2025 Category | Reference File | `client-web` | `client-mobile` | `backend-api` | `database-storage` | `auth-identity` | `infra-cicd` | `supply-chain-deps` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `A01:2025` Broken Access Control | [`references/A01-broken-access-control.md`](A01-broken-access-control.md) | Secondary | Secondary | Primary | Primary | Primary | Secondary | N/A |
| `A02:2025` Security Misconfiguration | [`references/A02-security-misconfiguration.md`](A02-security-misconfiguration.md) | Primary | Primary | Primary | Primary | Secondary | Primary | Secondary |
| `A03:2025` Software Supply Chain Failures | [`references/A03-software-supply-chain-failures.md`](A03-software-supply-chain-failures.md) | Secondary | Secondary | Secondary | N/A | N/A | Primary | Primary |
| `A04:2025` Cryptographic Failures | [`references/A04-cryptographic-failures.md`](A04-cryptographic-failures.md) | Secondary | Primary | Primary | Primary | Primary | Primary | N/A |
| `A05:2025` Injection | [`references/A05-injection.md`](A05-injection.md) | Primary | Secondary | Primary | Primary | Secondary | Secondary | N/A |
| `A06:2025` Insecure Design | [`references/A06-insecure-design.md`](A06-insecure-design.md) | Secondary | Secondary | Primary | Secondary | Primary | Secondary | N/A |
| `A07:2025` Authentication Failures | [`references/A07-authentication-failures.md`](A07-authentication-failures.md) | Secondary | Secondary | Primary | Secondary | Primary | Secondary | N/A |
| `A08:2025` Software or Data Integrity Failures | [`references/A08-software-or-data-integrity-failures.md`](A08-software-or-data-integrity-failures.md) | Secondary | Secondary | Primary | Secondary | Secondary | Primary | Primary |
| `A09:2025` Security Logging & Alerting Failures | [`references/A09-security-logging-and-alerting-failures.md`](A09-security-logging-and-alerting-failures.md) | Secondary | Secondary | Primary | Secondary | Primary | Primary | N/A |
| `A10:2025` Mishandling of Exceptional Conditions | [`references/A10-mishandling-of-exceptional-conditions.md`](A10-mishandling-of-exceptional-conditions.md) | Secondary | Secondary | Primary | Primary | Primary | Secondary | N/A |

## 3. Per-Area Focus Notes for Subagent Briefs

- **`client-web`**: Focus on DOM/template XSS (`A05`), security headers and source maps (`A02`), SRI and external CDN scripts (`A03`, `A08`), client storage of tokens/PII (`A04`, `A07`), and error boundaries leaking stack traces (`A10`).
- **`client-mobile`**: Focus on cleartext/ATS/network-security-config (`A02`, `A04`), deep-link/WebView exposure (`A01`, `A05`), local Keychain/Keystore and SQLite protection (`A04`), biometric/OAuth redirect handling (`A07`), and unsigned OTA/native deps (`A03`, `A08`).
- **`backend-api`**: Focus on server-side authorization/IDOR/SSRF (`A01`), query/command parameterization (`A05`), business-logic abuse/rate limits (`A06`), route auth guards (`A07`), deserialization/webhooks (`A08`), audit logging (`A09`), and fail-closed exception handling (`A10`).
- **`database-storage`**: Focus on tenant/row-level isolation and bucket ACLs (`A01`), default creds/public exposure (`A02`), encryption at rest and in transit (`A04`), raw SQL/stored proc concatenation (`A05`), and transaction rollback/error leakage (`A10`).
- **`auth-identity`**: Focus on RBAC/ABAC/claim checks (`A01`), password hashing and JWT/key crypto (`A04`), account recovery/step-up design (`A06`), MFA/brute-force/session fixation (`A07`), auth audit events (`A09`), and fail-closed auth error handling (`A10`).
- **`infra-cicd`**: Focus on hardening/IAM/container root/env parity (`A02`), CI action/base-image pinning and secret exposure (`A03`), TLS/KMS/HSM (`A04`), pipeline expression/shell injection (`A05`), signed artifacts/branch protection (`A08`), and centralized log/alert pipelines (`A09`).
- **`supply-chain-deps`**: Focus on SBOM, transitive dependency tracking, lockfile presence/integrity, unpinned registries, unused packages, and CVE/update automation (`A02`, `A03`, `A08`).

## 4. Exposure Tiers

Tag every finding and backlog item with exactly one `Exposure Tier` so deployed edge/runtime risks remain distinct from build-tree advisories and developer workstation scripts:

| Exposure Tier | Scope & Examples |
| --- | --- |
| `Production Runtime` | Deployed application code, runtime HTTP/API handlers, browser client bundles, edge/Worker/proxy configs, auth flows, production databases, and runtime dependencies executing on live traffic or user devices. |
| `Build/CI Tooling` | Build-time compilers, framework adapters/bundlers, CI/CD workflows, test runners, linters, and `devDependencies` that run during build or CI without serving production requests. |
| `Local Dev/Automation` | Developer workstation scripts, local daemon configs (`launchd`/cron), seed/CLI helpers, and local environment utilities never deployed to production or shared CI runners. |

When a finding spans multiple tiers (for example, `pnpm audit` covering both runtime and build packages, or a script shared across CI and local machines), tag the highest exposed tier and list sub-items by tier inside `Evidence` / `Impact`.

## 5. Canonical Owner Area for Shared Checks

When multiple areas evaluate the same cross-cutting control, one canonical owner area owns static/tool verification. In **Step 4**, if the canonical owner area already verified the shared check (`FAIL`, `PARTIAL`, or `PASS`), convert peer areas' `NEEDS_RUNTIME_CHECK` entries for that same scope to `Resolved by <owner-area>` in the Compact Audit Trail and exclude them from the Scorecard `Runtime Check` count and Section 4 Backlog. Keep `NEEDS_RUNTIME_CHECK` only when a peer area introduces a distinct, unverified runtime target outside the owner's checked scope.

| Shared Control Scope | Question IDs | Canonical Owner Area |
| --- | --- | --- |
| Dependency inventory, lockfile CVE audits (`pnpm audit` / `npm audit` / `pip-audit`), upgrade cadence | `A03-Q01`, `A03-Q02`, `A03-Q03`, `A03-Q08` | `supply-chain-deps` |
| CI/CD pipeline hardening, separation of duties, branch protection, artifact integrity | `A03-Q04`..`Q06`, `A03-Q11`, `A08-Q03`, `A08-Q04` | `infra-cicd` |
| Edge TLS versions/ciphers, HTTPS enforcement, certificate chains, security headers delivery | `A04-Q01`, `A04-Q04`, `A04-Q05`, `A04-Q11`, `A02-Q08` | `infra-cicd` |
| Off-host log shipping, tamper-proof sinks, centralized monitoring, alerting & playbooks | `A09-Q03`..`Q08`, `A09-Q12`..`Q14` | `infra-cicd` |
| Shared API/origin/CORS enforcement, rate limits, bot/Turnstile checks | `A01-Q01`, `A01-Q02`, `A06-Q01`, `A06-Q07`, `A07-Q02` | `backend-api` |
| Auth/session/token lifecycle (when dedicated auth layer exists; else `backend-api`) | `A07-Q01`..`Q12` | `auth-identity` |

## 6. Severity Calibration

Every `FAIL` or `PARTIAL` finding MUST carry `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` severity. Reserve `INFO` strictly for non-failing `NEEDS_RUNTIME_CHECK`, `PASS`, or `N/A` audit-trail notes.

| Severity | Calibration Criteria | Concrete Repo Examples |
| --- | --- | --- |
| `CRITICAL` | Directly exploitable auth/authz bypass, RCE/injection on untrusted input, exposed prod secrets, or missing access control on sensitive data. | Unauthenticated admin route, SQL/OS command injection on HTTP input, committed prod private key. |
| `HIGH` | Serious exploitability or fail-open control in production or promotion pipelines; critical/high CVEs in `Production Runtime` paths. | Unbounded `multipart/form-data` DoS, test/dev bypass missing `NODE_ENV` guard, `sh -c` injection in automation, unattended direct-to-prod deploys. |
| `MEDIUM` | Missing defense-in-depth, weak validation/headers, fail-open secondary controls, CI supply-chain gaps, or missing security audit logs. | Incomplete CSP (`unsafe-inline`), scheme-blind `.host` origin check, missing `--frozen-lockfile`/audit CI gates, unpinned external scripts without SRI, missing `403`/`429` structured logs. |
| `LOW` | Hygienic/boilerplate gaps, dead code, low-impact defaults, or missing process/runbook docs. | Missing custom `error.tsx`/`not-found.tsx`, unused hooks/components, missing `rel="noreferrer"`, local script `try/finally` cleanup, missing threat models or runbooks (`A06-Q11`, `A06-Q12`, `A09-Q14`). |

Group purely hygienic or boilerplate gaps (missing error pages, unused dev hooks, missing runbooks) as `LOW` so actionable `Production Runtime` bugs are never buried beneath process or boilerplate noise.
