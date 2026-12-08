---
id: A07:2025
title: A07:2025 Authentication Failures
source_url: https://top10.owasp.org/2025/A07_2025-Authentication_Failures/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A07:2025 Authentication Failures

Source: https://top10.owasp.org/2025/A07_2025-Authentication_Failures/

## Official Overview
Authentication failures occur when an attacker is able to trick a system into recognizing an invalid or incorrect user as legitimate. Weaknesses across credential stuffing and brute-force defenses, password policies and breached-credential checks, password storage, multi-factor authentication (MFA) and fallbacks, session identifier lifecycle management, and credential scope/audience validation allow unauthorized account access.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A07-Q01** `[Areas: auth-identity, backend-api, infra-cicd]` Does the application defend against automated credential stuffing and hybrid credential stuffing (password spray) attacks where attackers test breached lists or incremented/varied passwords (e.g., `Password1!`, `Password2!`, `Password3!`)?
- **A07-Q02** `[Areas: auth-identity, backend-api, infra-cicd]` Does the application quickly detect and block or throttle brute-force and other automated, scripted authentication attacks (without creating a denial-of-service vector)?
- **A07-Q03** `[Areas: auth-identity, backend-api, database-storage, infra-cicd]` Does the system disallow default, weak, or well-known passwords (such as `"Password1"` or `"admin"`/`"admin"`), especially for administrative accounts?
- **A07-Q04** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Does the application prevent users from creating new accounts or setting passwords using already known-breached credentials?
- **A07-Q05** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Are credential recovery and forgot-password flows free of weak or ineffective mechanisms such as "knowledge-based answers" and hardened against account enumeration?
- **A07-Q06** `[Areas: auth-identity, database-storage, backend-api]` Do data stores avoid plain text, encrypted (reversible), or weakly hashed passwords, using strong adaptive password hashing instead (cross-ref A04:2025 Cryptographic Failures)?
- **A07-Q07** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Is multi-factor authentication (MFA) implemented and enforced effectively where possible?
- **A07-Q08** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Are weak or ineffective MFA fallbacks disallowed when primary MFA is unavailable?
- **A07-Q09** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Are session identifiers kept out of URLs, hidden form fields, and other insecure client-accessible locations (stored instead in secure, HttpOnly cookies or secure native storage)?
- **A07-Q10** `[Areas: auth-identity, backend-api]` Does the application regenerate a new high-entropy session identifier after successful login rather than reusing the pre-login session identifier (preventing session fixation)?
- **A07-Q11** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Does the system properly invalidate user sessions and authentication tokens (including single sign-on (SSO) tokens / Single Logout) upon logout, idle timeout, and absolute timeout?
- **A07-Q12** `[Areas: auth-identity, backend-api]` Does the application properly assert and verify the scope and intended audience (`aud`, `iss`, and scopes) of provided credentials such as JWTs or OAuth tokens?

## Official How to Prevent (Classified Fix Controls)
Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A07-P01** `[Areas: auth-identity, backend-api, client-web, client-mobile]` Where possible, implement and enforce use of multi-factor authentication to prevent automated credential stuffing, brute force, and stolen credential reuse attacks.
- **A07-P02** `[Areas: client-web, client-mobile, auth-identity]` Where possible, encourage and enable the use of password managers, to help users make better choices.
- **A07-P03** `[Areas: auth-identity, backend-api, database-storage, infra-cicd]` Do not ship or deploy with any default credentials, particularly for admin users.
- **A07-P04** `[Areas: auth-identity, backend-api]` Implement weak password checks, such as testing new or changed passwords against the top 10,000 worst passwords list.
- **A07-P05** `[Areas: auth-identity, backend-api]` During new account creation and password changes validate against lists of known breached credentials (eg: using haveibeenpwned.com).
- **A07-P06** `[Areas: auth-identity, backend-api]` Align password length, complexity, and rotation policies with National Institute of Standards and Technology (NIST) 800-63b's guidelines in section 5.1.1 for Memorized Secrets or other modern, evidence-based password policies.
- **A07-P07** `[Areas: auth-identity, backend-api]` Do not force human beings to rotate passwords unless you suspect breach. If you suspect breach, force password resets immediately.
- **A07-P08** `[Areas: auth-identity, backend-api]` Ensure registration, credential recovery, and API pathways are hardened against account enumeration attacks by using the same messages for all outcomes ("Invalid username or password.").
- **A07-P09** `[Areas: auth-identity, backend-api, infra-cicd]` Limit or increasingly delay failed login attempts but be careful not to create a denial of service scenario. Log all failures and alert administrators when credential stuffing, brute force, or other attacks are detected or suspected.
- **A07-P10** `[Areas: auth-identity, backend-api, client-web]` Use a server-side, secure, built-in session manager that generates a new random session ID with high entropy after login. Session identifiers should not be in the URL, be securely stored in a secure cookie, and invalidated after logout, idle, and absolute timeouts.
- **A07-P11** `[Areas: auth-identity, backend-api]` Ideally, use a premade, well-trusted system to handle authentication, identity, and session management. Transfer this risk whenever possible by buying and utilizing a hardened and well tested system.
- **A07-P12** `[Areas: auth-identity, backend-api]` Verify the intended use of provided credentials, e.g. for JWTs validate `aud`, `iss` claims and scopes.

## Code & Config Evidence Signals
- **auth-identity**: Login, registration, password reset/recovery, and MFA handlers; JWT verification options (`audience`, `issuer`, `algorithms`, `exp`, scope checks); OAuth/OIDC/SSO logout and token revocation flows; session store and cookie flags (`HttpOnly`, `Secure`, `SameSite`, `Max-Age`).
- **backend-api**: Rate-limiting/lockout middleware on `/login`, `/register`, `/forgot-password`, `/token`; password policy validators and breached-password checks (HIBP/k-anonymity or denylists); error responses differentiating existing vs non-existing accounts; authentication bypasses via `X-Forwarded-For`, IP, or `Referer` headers (`CWE-291`, `CWE-293`).
- **database-storage**: Seed scripts, migrations, or fixtures containing default/hardcoded admin credentials (`CWE-259`, `CWE-798`, `CWE-1392`); user password columns using plaintext, reversible encryption, or fast hashes (`MD5`, `SHA-1`, unsalted `SHA-256`).
- **client-web / client-mobile**: Password input `autocomplete` attributes (`current-password`, `new-password`) blocking password managers; session/JWT tokens placed in URL query strings, hidden inputs, or unencrypted `localStorage`; insecure TLS/certificate validation (`CWE-295`).
- **infra-cicd**: Environment/config files with empty or default passwords (`CWE-258`); WAF/gateway rate-limiting and bot-mitigation configs; IdP/SSO Single Logout configuration.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-258` Empty Password in Configuration File
- `CWE-259` Use of Hard-coded Password
- `CWE-287` Improper Authentication
- `CWE-288` Authentication Bypass Using an Alternate Path or Channel
- `CWE-289` Authentication Bypass by Alternate Name
- `CWE-290` Authentication Bypass by Spoofing
- `CWE-291` Reliance on IP Address for Authentication
- `CWE-293` Using Referer Field for Authentication
- `CWE-294` Authentication Bypass by Capture-replay
- `CWE-295` Improper Certificate Validation
- `CWE-297` Improper Validation of Certificate with Host Mismatch
- `CWE-298` Improper Validation of Certificate with Host Mismatch
- `CWE-299` Improper Validation of Certificate with Host Mismatch
- `CWE-300` Channel Accessible by Non-Endpoint
- `CWE-302` Authentication Bypass by Assumed-Immutable Data
- `CWE-303` Incorrect Implementation of Authentication Algorithm
- `CWE-304` Missing Critical Step in Authentication
- `CWE-305` Authentication Bypass by Primary Weakness
- `CWE-306` Missing Authentication for Critical Function
- `CWE-307` Improper Restriction of Excessive Authentication Attempts
- `CWE-308` Use of Single-factor Authentication
- `CWE-309` Use of Password System for Primary Authentication
- `CWE-346` Origin Validation Error
- `CWE-350` Reliance on Reverse DNS Resolution for a Security-Critical Action
- `CWE-384` Session Fixation
- `CWE-521` Weak Password Requirements
- `CWE-613` Insufficient Session Expiration
- `CWE-620` Unverified Password Change
- `CWE-640` Weak Password Recovery Mechanism for Forgotten Password
- `CWE-798` Use of Hard-coded Credentials
- `CWE-940` Improper Verification of Source of a Communication Channel
- `CWE-941` Incorrectly Specified Destination in a Communication Channel
- `CWE-1390` Weak Authentication
- `CWE-1391` Use of Weak Credentials
- `CWE-1392` Use of Default Credentials
- `CWE-1393` Use of Default Password
