---
id: A06:2025
title: A06:2025 Insecure Design
source_url: https://top10.owasp.org/2025/A06_2025-Insecure_Design/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd, supply-chain-deps]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A06:2025 Insecure Design

Source: https://top10.owasp.org/2025/A06_2025-Insecure_Design/

## Official Overview
Insecure design represents weaknesses expressed as "missing or ineffective control design." OWASP distinguishes design flaws from implementation defects: a secure design can still have implementation defects, whereas an insecure design cannot be fixed by a perfect implementation because needed security controls were never created to defend against specific attacks. A primary contributor is the lack of business risk profiling inherent in the software or system, causing a failure to determine the required level of security design across Requirements and Resource Management, Secure Design, and the Secure Development Lifecycle.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A06-Q01** `[Areas: backend-api, auth-identity, database-storage, infra-cicd]` Does the system incorporate business risk profiling and explicit security control design (rather than missing or ineffective control design) to defend against expected attack vectors?
- **A06-Q02** `[Areas: backend-api, database-storage, auth-identity]` (Requirements and Resource Management) Are business and protection requirements defined for the confidentiality, integrity, availability, and authenticity of all data assets and expected business logic?
- **A06-Q03** `[Areas: backend-api, database-storage, infra-cicd]` (Requirements and Resource Management) Does the design account for application exposure and enforce robust tenant segregation (beyond basic access control) across tiers where multi-tenancy exists?
- **A06-Q04** `[Areas: backend-api, client-web, client-mobile, auth-identity, infra-cicd]` (Requirements and Resource Management) Are technical requirements compiled to cover both functional and non-functional security requirements?
- **A06-Q05** `[Areas: infra-cicd, backend-api]` (Requirements and Resource Management) Do project planning and resourcing cover all design, build, testing, and operational security activities rather than treating security as an add-on?
- **A06-Q06** `[Areas: backend-api, auth-identity, client-web, client-mobile]` (Secure Design) Is threat modeling integrated into refinement or design review activities to evaluate changes in data flows, access control, and other security controls?
- **A06-Q07** `[Areas: backend-api, client-web, client-mobile, database-storage]` (Secure Design) Are expected flows and failure states explicitly determined, agreed upon by responsible and impacted parties, and enforced server-side (never relying on client-side enforcement or security through obscurity)?
- **A06-Q08** `[Areas: backend-api, database-storage, auth-identity]` (Secure Design) Are assumptions and conditions for expected and failure flows analyzed, validated in code, enforced for proper behavior, and documented?
- **A06-Q09** `[Areas: backend-api, client-web, client-mobile, auth-identity]` (Secure Design) Do critical workflows (such as account recovery, group booking, checkout/inventory, or file upload) enforce domain logic rules, plausibility checks, interaction frequency limits, and anti-bot protections instead of weak patterns like security questions?
- **A06-Q10** `[Areas: infra-cicd, supply-chain-deps, backend-api, client-web, client-mobile]` (Secure Development Lifecycle) Does the repository reflect a secure development lifecycle using secure design patterns, a paved-road methodology, a secure component library, appropriate tooling, threat modeling, and incident post-mortems?
- **A06-Q11** `[Areas: infra-cicd, backend-api, auth-identity]` (Secure Development Lifecycle) Are security specialists engaged at project inception, throughout development, and during ongoing maintenance (e.g., structured with OWASP SAMM)?
- **A06-Q12** `[Areas: infra-cicd, backend-api, client-web, client-mobile]` (Secure Development Lifecycle) Does the engineering workflow foster developer self-responsibility, awareness, proactive risk mitigation, and regular security exchanges (such as threat modeling sessions) for key design decisions?

## Official How to Prevent (Classified Fix Controls)
Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A06-P01** `[Areas: infra-cicd, backend-api, auth-identity]` Establish and use a secure development lifecycle with AppSec professionals to help evaluate and design security and privacy-related controls.
- **A06-P02** `[Areas: backend-api, client-web, client-mobile, supply-chain-deps]` Establish and use a library of secure design patterns or paved-road components.
- **A06-P03** `[Areas: backend-api, auth-identity, database-storage]` Use threat modeling for critical parts of the application such as authentication, access control, business logic, and key flows.
- **A06-P04** `[Areas: infra-cicd, backend-api]` Use threat modeling as an educational tool to generate a security mindset.
- **A06-P05** `[Areas: infra-cicd, backend-api, client-web, client-mobile]` Integrate security language and controls into user stories.
- **A06-P06** `[Areas: client-web, client-mobile, backend-api, database-storage]` Integrate plausibility checks at each tier of your application (from frontend to backend).
- **A06-P07** `[Areas: backend-api, client-web, client-mobile, auth-identity]` Write unit and integration tests to validate that all critical flows are resistant to the threat model. Compile use-cases and misuse-cases for each tier of your application.
- **A06-P08** `[Areas: infra-cicd, backend-api, database-storage]` Segregate tier layers on the system and network layers, depending on the exposure and protection needs.
- **A06-P09** `[Areas: backend-api, database-storage, auth-identity, infra-cicd]` Segregate tenants robustly by design throughout all tiers.

## Code & Config Evidence Signals
- **backend-api**: Business logic handlers (checkout, booking, transfers, password/credential recovery), absence of server-side plausibility/rate/quantity checks, trusting client-supplied prices, states, or immutable parameters (`CWE-472`, `CWE-602`, `CWE-841`), race conditions on shared state (`CWE-362`), unrestricted file upload handling (`CWE-434`).
- **auth-identity**: Knowledge-based security questions (`CWE-640`), cleartext credential storage (`CWE-256`, `CWE-312`), missing multi-tenant isolation checks, missing interaction frequency controls (`CWE-799`).
- **client-web / client-mobile**: Client-only validation without server enforcement (`CWE-602`), sensitive parameters in GET query strings (`CWE-598`), persistent cookies or browser cache storing sensitive data (`CWE-525`, `CWE-539`), unsafe `window.opener` links (`CWE-1022`), UI framing/clickjacking misrepresentation (`CWE-451`, `CWE-1021`).
- **database-storage**: Shared multi-tenant schemas/tables missing tenant isolation keys or row-level security (`CWE-653`), unencrypted sensitive columns or files on disk (`CWE-311`, `CWE-313`).
- **infra-cicd / supply-chain-deps**: Network/tier segmentation manifests (VPC/subnet/k8s NetworkPolicy), missing threat models, ADRs, security unit/integration/misuse-case test suites, or paved-road shared security libraries.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-73` External Control of File Name or Path
- `CWE-183` Permissive List of Allowed Inputs
- `CWE-256` Unprotected Storage of Credentials
- `CWE-266` Incorrect Privilege Assignment
- `CWE-269` Improper Privilege Management
- `CWE-286` Incorrect User Management
- `CWE-311` Missing Encryption of Sensitive Data
- `CWE-312` Cleartext Storage of Sensitive Information
- `CWE-313` Cleartext Storage in a File or on Disk
- `CWE-316` Cleartext Storage of Sensitive Information in Memory
- `CWE-362` Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')
- `CWE-382` J2EE Bad Practices: Use of System.exit()
- `CWE-419` Unprotected Primary Channel
- `CWE-434` Unrestricted Upload of File with Dangerous Type
- `CWE-436` Interpretation Conflict
- `CWE-444` Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling')
- `CWE-451` User Interface (UI) Misrepresentation of Critical Information
- `CWE-454` External Initialization of Trusted Variables or Data Stores
- `CWE-472` External Control of Assumed-Immutable Web Parameter
- `CWE-501` Trust Boundary Violation
- `CWE-522` Insufficiently Protected Credentials
- `CWE-525` Use of Web Browser Cache Containing Sensitive Information
- `CWE-539` Use of Persistent Cookies Containing Sensitive Information
- `CWE-598` Use of GET Request Method With Sensitive Query Strings
- `CWE-602` Client-Side Enforcement of Server-Side Security
- `CWE-628` Function Call with Incorrectly Specified Arguments
- `CWE-642` External Control of Critical State Data
- `CWE-646` Reliance on File Name or Extension of Externally-Supplied File
- `CWE-653` Insufficient Compartmentalization
- `CWE-656` Reliance on Security Through Obscurity
- `CWE-657` Violation of Secure Design Principles
- `CWE-676` Use of Potentially Dangerous Function
- `CWE-693` Protection Mechanism Failure
- `CWE-799` Improper Control of Interaction Frequency
- `CWE-807` Reliance on Untrusted Inputs in a Security Decision
- `CWE-841` Improper Enforcement of Behavioral Workflow
- `CWE-1021` Improper Restriction of Rendered UI Layers or Frames
- `CWE-1022` Use of Web Link to Untrusted Target with window.opener Access
- `CWE-1125` Excessive Attack Surface
