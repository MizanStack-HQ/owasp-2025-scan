---
id: A10:2025
title: A10:2025 Mishandling of Exceptional Conditions
source_url: https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A10:2025 Mishandling of Exceptional Conditions

Source: https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/

## Official Overview
Mishandling exceptional conditions happens when programs fail to prevent, detect, and respond to unusual and unpredictable situations, leading to crashes, unexpected behavior, and security vulnerabilities. This stems from three core failings: failing to prevent an unusual situation from happening, failing to identify it as it happens, or responding poorly or not at all afterwards, which can expose logic bugs, overflows, race conditions, fraudulent transactions, or memory, state, resource, timing, authentication, and authorization flaws.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A10-Q01** `[Areas: backend-api, client-web, client-mobile, database-storage, infra-cicd]` (Core Failing 1 - Prevent) Does the application prevent unusual and unpredictable situations from occurring through strict input validation, resource limits/quotas, rate limiting, and defensive precondition checks?
- **A10-Q02** `[Areas: backend-api, client-web, client-mobile, database-storage, auth-identity]` (Core Failing 2 - Identify) Does the application identify exceptional conditions directly as they occur at the functions where errors arise (rather than ignoring return values, missing error checks, or relying solely on late high-level handlers)?
- **A10-Q03** `[Areas: backend-api, database-storage, auth-identity, infra-cicd]` (Core Failing 3 - Respond) Does the application respond safely and predictably when an exceptional condition occurs (failing closed, cleaning up resources, logging/alerting, and never falling into an unknown or unpredictable state)?
- **A10-Q04** `[Areas: backend-api, client-web, client-mobile]` Are missing, poor, or incomplete input validation flaws eliminated (including missing/extra parameters, division by zero, null pointer dereferences, and hazardous character handling)?
- **A10-Q05** `[Areas: backend-api, client-web, client-mobile]` Are errors caught and handled meaningfully at the local function level where they occur (avoiding overly generic catch/throws declarations and late high-level-only handling), backed by a centralized global exception handler?
- **A10-Q06** `[Areas: backend-api, database-storage, infra-cicd]` Are unexpected environmental states (such as memory exhaustion, privilege/permission errors, file upload failures, or network disruptions) handled cleanly with guaranteed resource cleanup (`finally`/`defer`/context managers) so locks, connections, and handles are not leaked?
- **A10-Q07** `[Areas: backend-api, client-web, client-mobile, auth-identity]` Is exception handling consistent across the application, with every error condition, status code, return value, and `switch`/multi-condition `default` branch checked and acted upon?
- **A10-Q08** `[Areas: backend-api, database-storage]` Does error handling prevent logic bugs, overflows, and timing/race conditions across exceptional execution paths?
- **A10-Q09** `[Areas: backend-api, database-storage]` Do multi-step and financial transactions roll back completely and fail closed on any mid-transaction failure or interruption, preventing state corruption and fraudulent or duplicate transactions?
- **A10-Q10** `[Areas: auth-identity, backend-api, database-storage, infra-cicd]` Does error handling protect availability, confidentiality, and integrity by preventing resource-exhaustion DoS, memory/state corruption, and authentication or authorization fail-open bypasses?
- **A10-Q11** `[Areas: backend-api, client-web, client-mobile, infra-cicd]` Are user-facing error responses and custom error pages free of raw stack traces, database error details, and debugging code so sensitive reconnaissance information is not exposed?

## Official How to Prevent (Classified Fix Controls)
Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A10-P01** `[Areas: backend-api, client-web, client-mobile, database-storage]` Plan for exceptional conditions ("expect the worst"): catch every possible system error directly at the place where it occurs and handle it meaningfully to solve the problem and ensure recovery.
- **A10-P02** `[Areas: backend-api, client-web, client-mobile, infra-cicd]` As part of handling an error, return/throw an understandable error to inform the user (without leaking sensitive details), log the event, and issue an alert when justified.
- **A10-P03** `[Areas: backend-api, client-web, client-mobile]` Put a global exception handler in place in case there is ever an exceptional condition missed locally.
- **A10-P04** `[Areas: infra-cicd, backend-api]` Use monitoring and observability tooling that watches for repeated errors or patterns indicating an ongoing attack, and automatically responds, defends, or blocks scripts and bots targeting error-handling weaknesses.
- **A10-P05** `[Areas: backend-api, database-storage]` Always fail closed on mid-transaction errors: roll back every part of the transaction and start again rather than attempting to recover partway through.
- **A10-P06** `[Areas: backend-api, infra-cicd, database-storage]` Add rate limiting, resource quotas, throttling, and bounds wherever possible so nothing is limitless, preventing exceptional conditions, denial of service, brute-force attacks, and excessive cloud bills.
- **A10-P07** `[Areas: backend-api, infra-cicd]` Above a threshold rate, consider emitting identical repeated errors only as statistical summaries (how often they occurred and in what time frame) appended to the original message so automated logging and monitoring (see A09:2025) are not disrupted.
- **A10-P08** `[Areas: backend-api, client-web, client-mobile]` Enforce strict input validation (with sanitization or escaping for potentially hazardous characters that must be accepted).
- **A10-P09** `[Areas: backend-api, client-web, client-mobile, infra-cicd]` Centralize error handling, logging, monitoring, alerting, and a single global exception handler so an application handles exceptional conditions in one place, the same way each time.
- **A10-P10** `[Areas: infra-cicd, backend-api, auth-identity]` Define project security requirements for exceptional condition handling, perform threat modeling and secure design reviews during the design phase, run code review or static analysis, and execute stress, performance, and penetration testing on the final system.
- **A10-P11** `[Areas: infra-cicd, backend-api]` Standardize exceptional condition handling uniformly across the entire organization so code can be easily reviewed and audited for errors in this security control.

## Code & Config Evidence Signals
- **backend-api**: Empty `catch` blocks or `catch (Exception)` swallowing errors (`CWE-390`, `CWE-396`); unchecked return values/HTTP status codes (`CWE-252`, `CWE-391`, `CWE-394`); missing `finally`/`defer`/cleanup releasing file handles, locks, or DB connections (`CWE-460`); missing rate limits, timeouts, or upload size/count quotas; missing `default` branch or `break` in `switch` (`CWE-478`, `CWE-484`); stack traces or SQL errors returned in HTTP responses (`CWE-209`, `CWE-550`); debug flags enabled (`DEBUG=true`, `CWE-215`).
- **auth-identity**: `try/catch` around auth or permission checks that falls through or defaults to `allow` on exception (`CWE-636`, `CWE-274`, `CWE-280`).
- **database-storage**: Multi-step write operations (e.g., debit/credit/log) executed outside an atomic DB transaction or lacking rollback on partial failure.
- **client-web / client-mobile**: Missing React ErrorBoundary / global unhandled rejection handlers; unhandled null/undefined dereferences (`CWE-476`); missing custom 404/500 error pages (`CWE-756`).
- **infra-cicd**: Missing API gateway rate-limiting/throttling/quota rules; error-rate alert thresholds; stress/chaos/static-analysis checks in CI.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-209` Generation of Error Message Containing Sensitive Information
- `CWE-215` Insertion of Sensitive Information Into Debugging Code
- `CWE-234` Failure to Handle Missing Parameter
- `CWE-235` Improper Handling of Extra Parameters
- `CWE-248` Uncaught Exception
- `CWE-252` Unchecked Return Value
- `CWE-274` Improper Handling of Insufficient Privileges
- `CWE-280` Improper Handling of Insufficient Permissions or Privileges
- `CWE-369` Divide By Zero
- `CWE-390` Detection of Error Condition Without Action
- `CWE-391` Unchecked Error Condition
- `CWE-394` Unexpected Status Code or Return Value
- `CWE-396` Declaration of Catch for Generic Exception
- `CWE-397` Declaration of Throws for Generic Exception
- `CWE-460` Improper Cleanup on Thrown Exception
- `CWE-476` NULL Pointer Dereference
- `CWE-478` Missing Default Case in Multiple Condition Expression
- `CWE-484` Omitted Break Statement in Switch
- `CWE-550` Server-generated Error Message Containing Sensitive Information
- `CWE-636` Not Failing Securely ('Failing Open')
- `CWE-703` Improper Check or Handling of Exceptional Conditions
- `CWE-754` Improper Check for Unusual or Exceptional Conditions
- `CWE-755` Improper Handling of Exceptional Conditions
- `CWE-756` Missing Custom Error Page
