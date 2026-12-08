---
id: A08:2025
title: A08:2025 Software or Data Integrity Failures
source_url: https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd, supply-chain-deps]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A08:2025 Software or Data Integrity Failures

Source: https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/

## Official Overview
Software and data integrity failures relate to code and infrastructure that do not protect against invalid or untrusted code or data being treated as trusted and valid. Common weaknesses include relying on plugins, libraries, or modules from untrusted sources or CDNs, running insecure CI/CD pipelines without integrity verification or access segregation, applying unsigned auto-updates, and performing insecure deserialization of client-modifiable objects or data.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A08-Q01** `[Areas: backend-api, client-web, client-mobile, database-storage, auth-identity]` Does the application and infrastructure protect against invalid or untrusted code or data (including cookies, serialized state, or dynamic object attributes) being treated as trusted and valid?
- **A08-Q02** `[Areas: supply-chain-deps, client-web, client-mobile, backend-api]` Are all plugins, libraries, modules, and CDN/third-party web scripts consumed exclusively from trusted sources and repositories with integrity verification (such as Subresource Integrity hashes, lockfile checksums, and isolated origins)?
- **A08-Q03** `[Areas: infra-cicd, supply-chain-deps]` Does the CI/CD pipeline enforce code/configuration review, access control, segregation, and software integrity checks to prevent unauthorized access, malicious code, or system compromise?
- **A08-Q04** `[Areas: infra-cicd, supply-chain-deps]` Does the CI/CD pipeline pull code and build artifacts only from trusted sources and verify signatures or cryptographic integrity before use?
- **A08-Q05** `[Areas: client-mobile, client-web, backend-api, infra-cicd]` Does any auto-update or firmware/code update mechanism verify cryptographic signatures and source authenticity before downloading and applying updates?
- **A08-Q06** `[Areas: backend-api, database-storage, client-web, client-mobile]` Does the application reject or cryptographically verify/encrypt serialized or encoded data from untrusted clients instead of performing insecure deserialization?

## Official How to Prevent (Classified Fix Controls)
Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A08-P01** `[Areas: supply-chain-deps, infra-cicd, backend-api, client-web, client-mobile]` Use digital signatures or similar mechanisms to verify the software or data is from the expected source and has not been altered.
- **A08-P02** `[Areas: supply-chain-deps, infra-cicd]` Ensure libraries and dependencies, such as npm or Maven, are only consuming trusted repositories. If you have a higher risk profile, consider hosting an internal known-good repository that's vetted.
- **A08-P03** `[Areas: infra-cicd, backend-api, client-web, client-mobile]` Ensure that there is a review process for code and configuration changes to minimize the chance that malicious code or configuration could be introduced into your software pipeline.
- **A08-P04** `[Areas: infra-cicd]` Ensure that your CI/CD pipeline has proper segregation, configuration, and access control to ensure the integrity of the code flowing through the build and deploy processes.
- **A08-P05** `[Areas: backend-api, auth-identity, database-storage, client-web, client-mobile]` Ensure that unsigned or unencrypted serialized data is not received from untrusted clients and subsequently used without some form of integrity check or digital signature to detect tampering or replay of the serialized data.

## Code & Config Evidence Signals
- **supply-chain-deps**: Package manager configs (`.npmrc`, `pip.conf`, `pom.xml`, `build.gradle`, `Cargo.toml`) pointing to unvetted registries or missing lockfile integrity hashes; `curl | bash` or unsigned binary downloads in setup/build scripts (`CWE-494`); untrusted search paths (`CWE-426`, `CWE-427`).
- **infra-cicd**: GitHub Actions / GitLab CI / Jenkinsfiles using unpinned third-party actions (`@main` instead of commit SHA), missing branch protection / CODEOWNERS / PR review gates, shared build runners lacking environment segregation, missing artifact signing (Cosign/Sigstore/GPG).
- **client-web / client-mobile**: External `<script>` / `<link>` CDN tags missing `integrity="sha384-..."` and `crossorigin` (`CWE-829`, `CWE-830`); DNS/subdomain delegation exposing parent-domain auth cookies; unsigned OTA/self-update fetchers; exported Android components (`android:exported="true"`, `CWE-926`).
- **backend-api / database-storage / auth-identity**: Unsafe deserializers (`pickle.loads`, `yaml.load` without `SafeLoader`, Java `ObjectInputStream`, PHP `unserialize`, Node `node-serialize`, `BinaryFormatter`, `CWE-502`); unsigned/unverified cookies used in security decisions (`CWE-565`, `CWE-784`); prototype pollution or mass assignment of dynamically determined object attributes (`CWE-915`).

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-345` Insufficient Verification of Data Authenticity
- `CWE-353` Missing Support for Integrity Check
- `CWE-426` Untrusted Search Path
- `CWE-427` Uncontrolled Search Path Element
- `CWE-494` Download of Code Without Integrity Check
- `CWE-502` Deserialization of Untrusted Data
- `CWE-506` Embedded Malicious Code
- `CWE-509` Replicating Malicious Code (Virus or Worm)
- `CWE-565` Reliance on Cookies without Validation and Integrity Checking
- `CWE-784` Reliance on Cookies without Validation and Integrity Checking in a Security Decision
- `CWE-829` Inclusion of Functionality from Untrusted Control Sphere
- `CWE-830` Inclusion of Web Functionality from an Untrusted Source
- `CWE-915` Improperly Controlled Modification of Dynamically-Determined Object Attributes
- `CWE-926` Improper Export of Android Application Components
