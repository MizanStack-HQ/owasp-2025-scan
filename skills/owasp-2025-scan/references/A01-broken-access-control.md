---
id: A01:2025
title: A01:2025 Broken Access Control
source_url: https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A01:2025 Broken Access Control

Source: https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/

## Official Overview
Access control enforces policy such that users cannot act outside of their intended permissions. Failures typically lead to unauthorized information disclosure, modification or destruction of all data, or performing a business function outside the user's limits.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A01-Q01** `[Areas: backend-api, auth-identity, database-storage, infra-cicd]` Does the system violate the principle of least privilege (deny by default), making capabilities, roles, or resources available to anyone instead of restricting access to specific authorized capabilities, roles, or users?
- **A01-Q02** `[Areas: client-web, client-mobile, backend-api, auth-identity]` Can access control checks be bypassed by modifying the URL (parameter tampering or force browsing), internal application state, or the HTML page, or by using an attack tool that modifies API requests?
- **A01-Q03** `[Areas: backend-api, database-storage, auth-identity]` Does the application permit viewing or editing someone else's account or record simply by providing its unique identifier (insecure direct object references / IDOR)?
- **A01-Q04** `[Areas: backend-api, auth-identity]` Is an accessible API missing access controls for `POST`, `PUT`, or `DELETE` operations?
- **A01-Q05** `[Areas: backend-api, auth-identity, client-web, client-mobile]` Is elevation of privilege possible, such as acting as a user without being logged in or gaining privileges beyond those expected of the logged-in user (e.g., admin access)?
- **A01-Q06** `[Areas: backend-api, auth-identity, client-web, client-mobile]` Is metadata manipulation possible, such as replaying or tampering with a JSON Web Token (JWT) access control token, manipulating a cookie or hidden field to elevate privileges, or abusing JWT invalidation?
- **A01-Q07** `[Areas: backend-api, infra-cicd, client-web]` Does Cross-Origin Resource Sharing (CORS) misconfiguration allow API access from unauthorized or untrusted origins?
- **A01-Q08** `[Areas: client-web, backend-api, auth-identity, infra-cicd]` Is force browsing (guessing URLs) possible to reach authenticated pages as an unauthenticated user or privileged pages as a standard user?

## Official How to Prevent (Classified Fix Controls)
Access control is only effective when implemented in trusted server-side code or serverless APIs, where the attacker cannot modify the access control check or metadata. Developers and QA staff should include functional access control in their unit and integration tests.

Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A01-P01** `[Areas: backend-api, auth-identity, database-storage, infra-cicd]` Except for public resources, deny by default.
- **A01-P02** `[Areas: backend-api, auth-identity, infra-cicd]` Implement access control mechanisms once and reuse them throughout the application, including minimizing Cross-Origin Resource Sharing (CORS) usage.
- **A01-P03** `[Areas: backend-api, database-storage, auth-identity]` Model access controls should enforce record ownership rather than allowing users to create, read, update, or delete any record.
- **A01-P04** `[Areas: backend-api, database-storage]` Unique application business limit requirements should be enforced by domain models.
- **A01-P05** `[Areas: infra-cicd, backend-api, client-web]` Disable web server directory listing and ensure file metadata (e.g., `.git`) and backup files are not present within web roots.
- **A01-P06** `[Areas: backend-api, auth-identity, infra-cicd]` Log access control failures, alert admins when appropriate (e.g., repeated failures).
- **A01-P07** `[Areas: backend-api, auth-identity, infra-cicd]` Implement rate limits on API and controller access to minimize the harm from automated attack tooling.
- **A01-P08** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Stateful session identifiers should be invalidated on the server after logout. Stateless JWT tokens should be short-lived to minimize the window of opportunity for an attacker. For longer-lived JWTs, consider using refresh tokens and following OAuth standards to revoke access.
- **A01-P09** `[Areas: backend-api, auth-identity]` Use well-established toolkits or patterns that provide simple, declarative access controls.

## Code & Config Evidence Signals
- `client-web`: Client-side route guards, hidden admin UI elements without server enforcement, `withCredentials` / CORS client assumptions, JWT/session storage in `localStorage` or cookies, open redirects in query params.
- `client-mobile`: Deep-link / universal-link handlers trusting passed IDs, client-only feature flags or role checks, cached auth state after logout, unauthenticated API calls with user-supplied account IDs.
- `backend-api`: Route/controller definitions (`GET`/`POST`/`PUT`/`DELETE`/`PATCH`), auth/RBAC/ABAC middleware registration, object lookup queries (`WHERE id = ?` without `owner_id`/`tenant_id`), CORS `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` config, outbound HTTP/fetch SSRF sinks, rate-limiting middleware.
- `database-storage`: Row-Level Security (RLS) policies, DB role grants, multi-tenant schema/view isolation, primary-key lookup queries lacking ownership predicates, storage bucket ACLs.
- `auth-identity`: JWT verification (`alg`, signature, `exp`, `aud`, `iss`), token revocation/blocklist and logout session invalidation, OAuth/refresh token rotation, cookie flags (`SameSite`, `HttpOnly`, `Secure`), role/claim trust boundaries.
- `infra-cicd`: Reverse proxy / Nginx / CDN / API gateway routing rules, directory listing (`autoindex`), `.git` or backup file exposure in web roots, serverless/IAM resource policies, S3/object-store public access blocks.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-22` Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
- `CWE-23` Relative Path Traversal
- `CWE-36` Absolute Path Traversal
- `CWE-59` Improper Link Resolution Before File Access ('Link Following')
- `CWE-61` UNIX Symbolic Link (Symlink) Following
- `CWE-65` Windows Hard Link
- `CWE-200` Exposure of Sensitive Information to an Unauthorized Actor
- `CWE-201` Exposure of Sensitive Information Through Sent Data
- `CWE-219` Storage of File with Sensitive Data Under Web Root
- `CWE-276` Incorrect Default Permissions
- `CWE-281` Improper Preservation of Permissions
- `CWE-282` Improper Ownership Management
- `CWE-283` Unverified Ownership
- `CWE-284` Improper Access Control
- `CWE-285` Improper Authorization
- `CWE-352` Cross-Site Request Forgery (CSRF)
- `CWE-359` Exposure of Private Personal Information to an Unauthorized Actor
- `CWE-377` Insecure Temporary File
- `CWE-379` Creation of Temporary File in Directory with Insecure Permissions
- `CWE-402` Transmission of Private Resources into a New Sphere ('Resource Leak')
- `CWE-424` Improper Protection of Alternate Path
- `CWE-425` Direct Request ('Forced Browsing')
- `CWE-441` Unintended Proxy or Intermediary ('Confused Deputy')
- `CWE-497` Exposure of Sensitive System Information to an Unauthorized Control Sphere
- `CWE-538` Insertion of Sensitive Information into Externally-Accessible File or Directory
- `CWE-540` Inclusion of Sensitive Information in Source Code
- `CWE-548` Exposure of Information Through Directory Listing
- `CWE-552` Files or Directories Accessible to External Parties
- `CWE-566` Authorization Bypass Through User-Controlled SQL Primary Key
- `CWE-601` URL Redirection to Untrusted Site ('Open Redirect')
- `CWE-615` Inclusion of Sensitive Information in Source Code Comments
- `CWE-639` Authorization Bypass Through User-Controlled Key
- `CWE-668` Exposure of Resource to Wrong Sphere
- `CWE-732` Incorrect Permission Assignment for Critical Resource
- `CWE-749` Exposed Dangerous Method or Function
- `CWE-862` Missing Authorization
- `CWE-863` Incorrect Authorization
- `CWE-918` Server-Side Request Forgery (SSRF)
- `CWE-922` Insecure Storage of Sensitive Information
- `CWE-1275` Sensitive Cookie with Improper SameSite Attribute
