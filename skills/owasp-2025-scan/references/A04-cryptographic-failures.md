---
id: A04:2025
title: A04:2025 Cryptographic Failures
source_url: https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A04:2025 Cryptographic Failures

Source: https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/

## Official Overview
All data in transit should be encrypted at the transport layer (OSI layer 4), and sensitive data such as passwords, credit card numbers, health records, personal information, and business secrets requires extra protection at rest and in transit (OSI layer 7), especially under privacy laws (GDPR) or regulations (PCI DSS). See references ASVS: Cryptography (V11), Secure Communication (V12), and Data Protection (V14).

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A04-Q01** `[Areas: backend-api, auth-identity, database-storage, client-web, client-mobile, infra-cicd]` Are any old or weak cryptographic algorithms or protocols used either by default or in older code?
- **A04-Q02** `[Areas: backend-api, auth-identity, database-storage, infra-cicd, client-mobile]` Are default crypto keys in use, are weak crypto keys generated, are keys re-used, or is proper key management and rotation missing?
- **A04-Q03** `[Areas: backend-api, auth-identity, database-storage, infra-cicd, client-web, client-mobile]` Are crypto keys checked into source code repositories?
- **A04-Q04** `[Areas: backend-api, infra-cicd, client-web, client-mobile]` Is encryption not enforced, e.g., are any HTTP headers (browser) security directives or headers missing?
- **A04-Q05** `[Areas: backend-api, client-web, client-mobile, infra-cicd]` Is the received server certificate and the trust chain properly validated?
- **A04-Q06** `[Areas: backend-api, database-storage, auth-identity, client-mobile]` Are initialization vectors ignored, reused, or not generated sufficiently secure for the cryptographic mode of operation? Is an insecure mode of operation such as ECB in use? Is encryption used when authenticated encryption is more appropriate?
- **A04-Q07** `[Areas: auth-identity, backend-api, database-storage]` Are passwords being used as cryptographic keys in the absence of a password based key derivation function?
- **A04-Q08** `[Areas: backend-api, auth-identity, client-web, client-mobile]` Is randomness used that was not designed to meet cryptographic requirements? Even if the correct function is chosen, does it need to be seeded by the developer, and if not, has the developer over-written the strong seeding functionality built into it with a seed that lacks sufficient entropy/unpredictability?
- **A04-Q09** `[Areas: backend-api, auth-identity, database-storage, client-web, client-mobile]` Are deprecated hash functions such as MD5 or SHA1 in use, or are non-cryptographic hash functions used when cryptographic hash functions are needed?
- **A04-Q10** `[Areas: backend-api, auth-identity]` Are cryptographic error messages or side channel information exploitable, for example in the form of padding oracle attacks?
- **A04-Q11** `[Areas: backend-api, infra-cicd, auth-identity, client-mobile]` Can the cryptographic algorithm be downgraded or bypassed?

## Official How to Prevent (Classified Fix Controls)
Do the following, at a minimum, and consult the references. Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A04-P01** `[Areas: backend-api, database-storage, auth-identity]` Classify and label data processed, stored, or transmitted by an application. Identify which data is sensitive according to privacy laws, regulatory requirements, or business needs.
- **A04-P02** `[Areas: infra-cicd, auth-identity, backend-api, database-storage]` Store your most sensitive keys in a hardware or cloud-based HSM.
- **A04-P03** `[Areas: backend-api, auth-identity, client-web, client-mobile]` Use well-trusted implementations of cryptographic algorithms whenever possible.
- **A04-P04** `[Areas: backend-api, database-storage, client-web, client-mobile]` Don't store sensitive data unnecessarily. Discard it as soon as possible or use PCI DSS compliant tokenization or even truncation. Data that is not retained cannot be stolen.
- **A04-P05** `[Areas: database-storage, backend-api, client-mobile]` Make sure to encrypt all sensitive data at rest.
- **A04-P06** `[Areas: backend-api, auth-identity, infra-cicd, database-storage]` Ensure up-to-date and strong standard algorithms, protocols, and keys are in place; use proper key management.
- **A04-P07** `[Areas: infra-cicd, backend-api, client-web, client-mobile]` Encrypt all data in transit with protocols >= TLS 1.2 only, with forward secrecy (FS) ciphers, drop support for cipher block chaining (CBC) ciphers, support quantum key change algorithms. For HTTPS enforce encryption using HTTP Strict Transport Security (HSTS). Check everything with a tool.
- **A04-P08** `[Areas: backend-api, infra-cicd, client-web]` Disable caching for responses that contain sensitive data. This includes caching in your CDN, web server, and any application caching (eg: Redis).
- **A04-P09** `[Areas: backend-api, database-storage, auth-identity, infra-cicd]` Apply required security controls as per the data classification.
- **A04-P10** `[Areas: infra-cicd, backend-api]` Do not use unencrypted protocols such as FTP, and STARTTLS. Avoid using SMTP for transmitting confidential data.
- **A04-P11** `[Areas: auth-identity, backend-api, database-storage]` Store passwords using strong adaptive and salted hashing functions with a work factor (delay factor), such as Argon2, yescrypt, scrypt or PBKDF2-HMAC-SHA-512. For legacy systems using bcrypt, get more advice at OWASP Cheat Sheet: Password Storage.
- **A04-P12** `[Areas: backend-api, auth-identity, database-storage]` Initialization vectors must be chosen appropriate for the mode of operation. This could mean using a CSPRNG (cryptographically secure pseudo random number generator). For modes that require a nonce, the initialization vector (IV) does not need a CSPRNG. In all cases, the IV should never be used twice for a fixed key.
- **A04-P13** `[Areas: backend-api, database-storage, auth-identity]` Always use authenticated encryption instead of just encryption.
- **A04-P14** `[Areas: backend-api, auth-identity]` Keys should be generated cryptographically randomly and stored in memory as byte arrays. If a password is used, then it must be converted to a key via an appropriate password base key derivation function.
- **A04-P15** `[Areas: backend-api, auth-identity, client-web, client-mobile]` Ensure that cryptographic randomness is used where appropriate and that it has not been seeded in a predictable way or with low entropy. Most modern APIs do not require the developer to seed the CSPRNG to be secure.
- **A04-P16** `[Areas: backend-api, auth-identity, database-storage, infra-cicd]` Avoid deprecated cryptographic functions, block building methods and padding schemes, such as MD5, SHA1, Cipher Block Chaining Mode (CBC), PKCS number 1 v1.5.
- **A04-P17** `[Areas: infra-cicd, backend-api, auth-identity]` Ensure settings and configurations meet security requirements by having them reviewed by security specialists, tools designed for this purpose, or both.
- **A04-P18** `[Areas: infra-cicd, backend-api, auth-identity]` You need to prepare now for post quantum cryptography (PQC), see reference (ENISA) so that high risk systems are safe no later than the end of 2030.

## Code & Config Evidence Signals
- `client-web`: `http://` API/asset endpoints, `Math.random()` used for tokens/IDs/nonces, sensitive data cached in browser storage or lacking `Cache-Control: no-store` handling, weak client-side crypto libraries.
- `client-mobile`: Disabled TLS certificate validation (`TrustManager` accepting all certs, `NSURLSession` bypasses, `rejectUnauthorized: false`), cleartext HTTP config, hardcoded encryption keys/IVs in mobile bundle, non-encrypted local storage for PII/tokens instead of Keychain/Keystore.
- `backend-api`: Cipher usage (`AES/ECB`, `AES/CBC`, `DES`, `RC4`, `PKCS1Padding`), static/reused IVs, `md5`/`sha1` for integrity/passwords/tokens, non-CSPRNG (`Math.random`, `random.Random`, `rand()`), custom TLS clients with `verify=False` or `InsecureSkipVerify: true`, missing `Strict-Transport-Security` or `Cache-Control: no-store` on sensitive responses, FTP/SMTP/STARTTLS usage, padding/crypto exception leakage.
- `database-storage`: Unencrypted PII/payment/health columns, Redis/cache storing unencrypted sensitive payloads, DB connections without `sslmode=require`/`verify-full`, unencrypted backups or storage volumes.
- `auth-identity`: Password hashing with `MD5`/`SHA-1`/`SHA-256` or unsalted hashes instead of Argon2/yescrypt/scrypt/PBKDF2-HMAC-SHA-512, passwords used directly as keys without a KDF, JWT `alg: "none"` or weak HMAC secrets committed in repo, predictable session/reset token generation, non-constant-time token/MAC comparison.
- `infra-cicd`: Private keys, `.pem`, `.p12`, `.jks`, or encryption keys committed to git, TLS < 1.2 or CBC ciphers enabled in Nginx/ALB/Ingress/Cloudflare configs, missing HSTS headers, KMS/HSM key rotation disabled, CDN caching sensitive API routes.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-261` Weak Encoding for Password
- `CWE-296` Improper Following of a Certificate's Chain of Trust
- `CWE-319` Cleartext Transmission of Sensitive Information
- `CWE-320` Key Management Errors (Prohibited)
- `CWE-321` Use of Hard-coded Cryptographic Key
- `CWE-322` Key Exchange without Entity Authentication
- `CWE-323` Reusing a Nonce, Key Pair in Encryption
- `CWE-324` Use of a Key Past its Expiration Date
- `CWE-325` Missing Required Cryptographic Step
- `CWE-326` Inadequate Encryption Strength
- `CWE-327` Use of a Broken or Risky Cryptographic Algorithm
- `CWE-328` Reversible One-Way Hash
- `CWE-329` Not Using a Random IV with CBC Mode
- `CWE-330` Use of Insufficiently Random Values
- `CWE-331` Insufficient Entropy
- `CWE-332` Insufficient Entropy in PRNG
- `CWE-334` Small Space of Random Values
- `CWE-335` Incorrect Usage of Seeds in Pseudo-Random Number Generator(PRNG)
- `CWE-336` Same Seed in Pseudo-Random Number Generator (PRNG)
- `CWE-337` Predictable Seed in Pseudo-Random Number Generator (PRNG)
- `CWE-338` Use of Cryptographically Weak Pseudo-Random Number Generator(PRNG)
- `CWE-340` Generation of Predictable Numbers or Identifiers
- `CWE-342` Predictable Exact Value from Previous Values
- `CWE-347` Improper Verification of Cryptographic Signature
- `CWE-523` Unprotected Transport of Credentials
- `CWE-757` Selection of Less-Secure Algorithm During Negotiation('Algorithm Downgrade')
- `CWE-759` Use of a One-Way Hash without a Salt
- `CWE-760` Use of a One-Way Hash with a Predictable Salt
- `CWE-780` Use of RSA Algorithm without OAEP
- `CWE-916` Use of Password Hash With Insufficient Computational Effort
- `CWE-1240` Use of a Cryptographic Primitive with a Risky Implementation
- `CWE-1241` Use of Predictable Algorithm in Random Number Generator
