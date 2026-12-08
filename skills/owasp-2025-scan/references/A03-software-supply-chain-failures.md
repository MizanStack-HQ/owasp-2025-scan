---
id: A03:2025
title: A03:2025 Software Supply Chain Failures
source_url: https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, infra-cicd, supply-chain-deps]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A03:2025 Software Supply Chain Failures

Source: https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/

## Official Overview
Software supply chain failures are breakdowns or other compromises in the process of building, distributing, or updating software. They are often caused by vulnerabilities or malicious changes in third-party code, tools, or other dependencies that the system relies on.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A03-Q01** `[Areas: supply-chain-deps, client-web, client-mobile, backend-api]` Do you fail to carefully track the versions of all components that you use (both client-side and server-side), including both directly used components and nested (transitive) dependencies?
- **A03-Q02** `[Areas: supply-chain-deps, client-web, client-mobile, backend-api, database-storage, infra-cicd]` Is any software vulnerable, unsupported, or out of date, including the OS, web/application server, database management system (DBMS), applications, APIs and all components, runtime environments, and libraries?
- **A03-Q03** `[Areas: supply-chain-deps, infra-cicd]` Do you fail to scan for vulnerabilities regularly and subscribe to security bulletins related to the components you use?
- **A03-Q04** `[Areas: infra-cicd, supply-chain-deps]` Do you lack a change management process or tracking of changes within your supply chain (including IDEs, IDE extensions and updates, organization code repository changes, sandboxes, image and library repositories, and how artifacts are created and stored)?
- **A03-Q05** `[Areas: infra-cicd, supply-chain-deps]` Have you failed to harden every part of your supply chain, with a special focus on access control and the application of least privilege?
- **A03-Q06** `[Areas: infra-cicd]` Do your supply chain systems lack separation of duty, allowing a single person to write code and promote it all the way to production without oversight from another human being?
- **A03-Q07** `[Areas: supply-chain-deps, client-web, client-mobile, backend-api, infra-cicd]` Are components from untrusted sources, across any part of the tech stack, used in or able to impact production environments?
- **A03-Q08** `[Areas: supply-chain-deps, infra-cicd, backend-api, database-storage]` Do you fail to fix or upgrade the underlying platform, frameworks, and dependencies in a risk-based, timely fashion (e.g., patching only monthly or quarterly under change control, leaving days or months of unnecessary exposure)?
- **A03-Q09** `[Areas: supply-chain-deps, infra-cicd, backend-api, client-web, client-mobile]` Do software developers fail to test the compatibility of updated, upgraded, or patched libraries?
- **A03-Q10** `[Areas: infra-cicd, backend-api, database-storage, supply-chain-deps]` Do you fail to secure the configurations of every part of your system (see A02:2025-Security Misconfiguration)?
- **A03-Q11** `[Areas: infra-cicd]` Does your CI/CD pipeline have weaker security than the systems it builds and deploys, especially if it is complex?

## Official How to Prevent (Classified Fix Controls)
Every organization must ensure an ongoing plan for monitoring, triaging, and applying updates or configuration changes for the lifetime of the application or portfolio.

Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

**Patch Management Process Controls:**
- **A03-P01** `[Areas: supply-chain-deps, infra-cicd]` Centrally generate and manage the Software Bill of Materials (SBOM) of your entire software.
- **A03-P02** `[Areas: supply-chain-deps]` Track not just your direct dependencies, but their (transitive) dependencies, and so on.
- **A03-P03** `[Areas: supply-chain-deps, client-web, client-mobile, backend-api, infra-cicd]` Reduce attack surface by removing unused dependencies, unnecessary features, components, files, and documentation.
- **A03-P04** `[Areas: supply-chain-deps, client-web, client-mobile, backend-api]` Continuously inventory the versions of both client-side and server-side components (e.g., frameworks, libraries) and their dependencies using tools like OWASP Dependency Track, OWASP Dependency Check, retire.js, etc.
- **A03-P05** `[Areas: supply-chain-deps, infra-cicd]` Continuously monitor sources like Common Vulnerability and Exposures (CVE), National Vulnerability Database (NVD), and Open Source Vulnerabilities (OSV) for vulnerabilities in the components you use. Use software composition analysis, software supply chain, or security-focused SBOM tools to automate the process. Subscribe to alerts for security vulnerabilities related to components you use.
- **A03-P06** `[Areas: supply-chain-deps, infra-cicd, client-web, client-mobile, backend-api]` Only obtain components from official (trusted) sources over secure links. Prefer signed packages to reduce the chance of including a modified, malicious component (see A08:2025-Software and Data Integrity Failures).
- **A03-P07** `[Areas: supply-chain-deps]` Deliberately choose which version of a dependency you use and upgrade only when there is need.
- **A03-P08** `[Areas: supply-chain-deps, backend-api, client-web, client-mobile]` Monitor for libraries and components that are unmaintained or do not create security patches for older versions. If patching is not possible, consider migrating to an alternative. If that is not possible, consider deploying a virtual patch to monitor, detect, or protect against the discovered issue.
- **A03-P09** `[Areas: infra-cicd, supply-chain-deps]` Update your CI/CD, IDE, and any other developer tooling regularly.
- **A03-P10** `[Areas: infra-cicd]` Avoid deploying updates to all systems simultaneously. Use staged rollouts or canary deployments to limit exposure in case a trusted vendor is compromised.

**Change Management & Tracking Process Controls (track changes to):**
- **A03-P11** `[Areas: infra-cicd]` CI/CD settings (all build tools and pipelines).
- **A03-P12** `[Areas: infra-cicd]` Code repositories.
- **A03-P13** `[Areas: infra-cicd]` Sandbox areas.
- **A03-P14** `[Areas: infra-cicd]` Developer IDEs.
- **A03-P15** `[Areas: supply-chain-deps, infra-cicd]` SBOM tooling, and created artifacts.
- **A03-P16** `[Areas: infra-cicd, backend-api]` Logging systems and logs.
- **A03-P17** `[Areas: infra-cicd, backend-api, supply-chain-deps]` Third party integrations, such as SaaS.
- **A03-P18** `[Areas: infra-cicd, supply-chain-deps]` Artifact repositories.
- **A03-P19** `[Areas: infra-cicd, supply-chain-deps]` Container registries.

**Supply Chain System Hardening Controls (enable MFA and lock down IAM):**
- **A03-P20** `[Areas: infra-cicd]` Your code repository (which includes not checking in secrets, protecting branches, backups).
- **A03-P21** `[Areas: infra-cicd]` Developer workstations (regular patching, MFA, monitoring, and more).
- **A03-P22** `[Areas: infra-cicd]` Your build server & CI/CD (separation of duties, access control, signed builds, environment-scoped secrets, tamper-evident logs, more).
- **A03-P23** `[Areas: infra-cicd, supply-chain-deps]` Your artifacts (ensure integrity via provenance, signing, and time stamping, promote artifacts rather than rebuilding for each environment, ensure builds are immutable).
- **A03-P24** `[Areas: infra-cicd]` Infrastructure as code (managed like all code, including use of PRs and version control).

## Code & Config Evidence Signals
- `supply-chain-deps`: Lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `requirements.txt`, `Pipfile.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`, `pubspec.lock`, `Podfile.lock`, `gradle.lockfile`), unpinned ranges (`*`, `^`, `latest`), custom/untrusted package registries (`.npmrc`, `pip.conf`), lifecycle scripts (`postinstall`), vendored third-party libraries, SBOM or SCA config (`.dependabot.yml`, `renovate.json`, `trivy`, `syft`, `osv-scanner`).
- `client-web`: Unpinned third-party `<script>` CDN tags without SRI, outdated frontend frameworks/bundler plugins, `package.json` browser deps.
- `client-mobile`: CocoaPods/SPM/Gradle/Pub dependencies with unpinned versions or third-party binary SDKs from untrusted sources, outdated mobile SDKs.
- `backend-api`: Outdated web frameworks, ORMs, runtime versions (`engines`, `.python-version`, `go.mod`), unverified third-party SaaS SDK integrations.
- `database-storage`: Outdated DBMS engine versions pinned in `docker-compose.yml`, Terraform/RDS specs, or migration/extension images.
- `infra-cicd`: GitHub Actions / GitLab CI workflows using unpinned third-party actions (`@main` instead of commit SHA), missing environment approval gates / separation of duties, broad `GITHUB_TOKEN` or cloud IAM permissions, unpinned base images (`FROM node:latest`), missing artifact signing/provenance, missing SAST/SCA steps, IaC not in version control.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-447` Use of Obsolete Function
- `CWE-1035` 2017 Top 10 A9: Using Components with Known Vulnerabilities
- `CWE-1104` Use of Unmaintained Third Party Components
- `CWE-1329` Reliance on Component That is Not Updateable
- `CWE-1357` Reliance on Insufficiently Trustworthy Component
- `CWE-1395` Dependency on Vulnerable Third-Party Component
