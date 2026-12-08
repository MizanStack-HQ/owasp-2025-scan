---
id: A02:2025
title: A02:2025 Security Misconfiguration
source_url: https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd, supply-chain-deps]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A02:2025 Security Misconfiguration

Source: https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/

## Official Overview
Security misconfiguration is when a system, application, or cloud service is set up incorrectly from a security perspective, creating vulnerabilities. Without a concerted, repeatable application security configuration hardening process, systems are at a higher risk.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A02-Q01** `[Areas: infra-cicd, backend-api, database-storage, client-web, client-mobile]` Is the application missing appropriate security hardening across any part of the application stack, or does it have improperly configured permissions on cloud services?
- **A02-Q02** `[Areas: infra-cicd, backend-api, database-storage, client-web, client-mobile]` Are unnecessary features enabled or installed (e.g., unnecessary ports, services, pages, accounts, testing frameworks, or privileges)?
- **A02-Q03** `[Areas: auth-identity, backend-api, database-storage, infra-cicd]` Are default accounts and their passwords still enabled and unchanged?
- **A02-Q04** `[Areas: backend-api, client-web, infra-cicd]` Is there a lack of central configuration for intercepting excessive error messages, causing error handling to reveal stack traces or other overly informative error messages to users?
- **A02-Q05** `[Areas: backend-api, database-storage, infra-cicd, supply-chain-deps, auth-identity]` For upgraded systems, are the latest security features disabled or not configured securely?
- **A02-Q06** `[Areas: backend-api, infra-cicd, auth-identity, database-storage]` Does excessive prioritization of backward compatibility lead to an insecure configuration?
- **A02-Q07** `[Areas: backend-api, database-storage, client-web, client-mobile, infra-cicd]` Are the security settings in the application servers, application frameworks (e.g., Struts, Spring, ASP.NET), libraries, databases, etc., not set to secure values?
- **A02-Q08** `[Areas: backend-api, client-web, infra-cicd]` Does the server fail to send security headers or directives, or are they not set to secure values?

## Official How to Prevent (Classified Fix Controls)
Secure installation processes should be implemented, using the following controls. Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A02-P01** `[Areas: infra-cicd, backend-api, database-storage]` A repeatable hardening process enabling the fast and easy deployment of another environment that is appropriately locked down. Development, QA, and production environments should all be configured identically, with different credentials used in each environment. This process should be automated to minimize the effort required to set up a new secure environment.
- **A02-P02** `[Areas: infra-cicd, backend-api, supply-chain-deps, client-web, client-mobile]` A minimal platform without any unnecessary features, components, documentation, or samples. Remove or do not install unused features and frameworks.
- **A02-P03** `[Areas: infra-cicd, database-storage, supply-chain-deps]` A task to review and update the configurations appropriate to all security notes, updates, and patches as part of the patch management process (see A03 Software Supply Chain Failures). Review cloud storage permissions (e.g., S3 bucket permissions).
- **A02-P04** `[Areas: infra-cicd, backend-api, database-storage]` A segmented application architecture provides effective and secure separation between components or tenants, with segmentation, containerization, or cloud security groups (ACLs).
- **A02-P05** `[Areas: backend-api, client-web, infra-cicd]` Sending security directives to clients, e.g., Security Headers.
- **A02-P06** `[Areas: infra-cicd, backend-api, database-storage]` An automated process to verify the effectiveness of the configurations and settings in all environments.
- **A02-P07** `[Areas: backend-api, infra-cicd]` Proactively add a central configuration to intercept excessive error messages as a backup.
- **A02-P08** `[Areas: infra-cicd, backend-api]` If these verifications are not automated, they should be manually verified annually at a minimum.
- **A02-P09** `[Areas: infra-cicd, auth-identity, backend-api, database-storage]` Use identity federation, short-lived credentials, or role-based access mechanisms provided by the underlying platform instead of embedding static keys or secrets in code, configuration files, or pipelines.

## Code & Config Evidence Signals
- `client-web`: `DEBUG`/`dev` flags enabled in production builds, source maps shipped publicly, missing CSP/HSTS/`X-Frame-Options`/`X-Content-Type-Options` meta or server headers, permissive `crossdomain.xml` or CORS wildcards.
- `client-mobile`: `android:debuggable="true"`, `usesCleartextTraffic="true"`, ATS exceptions in `Info.plist`, embedded static API keys or dev endpoints in app config, unguarded debug menus.
- `backend-api`: Framework debug mode (`DEBUG=True`, `APP_DEBUG=true`, `NODE_ENV!=production`, Spring Actuator endpoints exposed), global exception handlers leaking stack traces, XML parser XXE/DTD settings, insecure cookie flags (`Secure`, `HttpOnly`), static secrets in config files.
- `database-storage`: Default DB credentials (`postgres`, `root`, `admin`), unencrypted connection strings, overly permissive network/bind configs (`0.0.0.0`), public cloud bucket/blob ACLs, unsegmented tenant permissions.
- `auth-identity`: Legacy auth protocols enabled for backward compatibility, unchanged seeded admin accounts, static OAuth/JWT signing keys committed in config or env templates, cookies lacking `HttpOnly`/`Secure`.
- `infra-cicd`: `Dockerfile` running as `root` or including sample/dev tools, Terraform/CloudFormation/K8s manifests with wildcard IAM or open security groups (`0.0.0.0/0`), static secrets in CI/CD YAML or `.env` files, missing environment parity or automated config checks, directory listing enabled on web server/proxy.
- `supply-chain-deps`: Dev/test frameworks bundled in production dependencies, outdated framework major versions with insecure legacy defaults left active.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-5` J2EE Misconfiguration: Data Transmission Without Encryption
- `CWE-11` ASP.NET Misconfiguration: Creating Debug Binary
- `CWE-13` ASP.NET Misconfiguration: Password in Configuration File
- `CWE-15` External Control of System or Configuration Setting
- `CWE-16` Configuration
- `CWE-260` Password in Configuration File
- `CWE-315` Cleartext Storage of Sensitive Information in a Cookie
- `CWE-489` Active Debug Code
- `CWE-526` Exposure of Sensitive Information Through Environmental Variables
- `CWE-547` Use of Hard-coded, Security-relevant Constants
- `CWE-611` Improper Restriction of XML External Entity Reference
- `CWE-614` Sensitive Cookie in HTTPS Session Without 'Secure' Attribute
- `CWE-776` Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')
- `CWE-942` Permissive Cross-domain Policy with Untrusted Domains
- `CWE-1004` Sensitive Cookie Without 'HttpOnly' Flag
- `CWE-1174` ASP.NET Misconfiguration: Improper Model Validation
