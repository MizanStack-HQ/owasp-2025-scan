---
id: A09:2025
title: A09:2025 Security Logging & Alerting Failures
source_url: https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A09:2025 Security Logging & Alerting Failures

Source: https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/

## Official Overview
Without logging and monitoring, attacks and breaches cannot be detected, and without alerting it is very difficult to respond quickly and effectively during a security incident. Logging and alerting failures arise when auditable events are missing or inconsistent, log integrity and encoding are unprotected, logs are unbacked-up or unmonitored, alerts lack clear use cases, thresholds, or playbooks, or logs leak sensitive PII/PHI data.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A09-Q01** `[Areas: auth-identity, backend-api, database-storage]` Are all auditable events (such as logins, failed logins, access control failures, server-side input validation failures, and high-value transactions) logged consistently rather than omitted or logging only successes?
- **A09-Q02** `[Areas: backend-api, auth-identity, client-web, client-mobile]` Do warnings and errors generate adequate, clear, and structured log messages with sufficient context?
- **A09-Q03** `[Areas: database-storage, infra-cicd, backend-api]` Is the integrity of logs and audit trails properly protected from tampering or deletion (e.g., append-only storage or write-once sinks)?
- **A09-Q04** `[Areas: infra-cicd, backend-api, auth-identity]` Are application and API logs continuously monitored for suspicious activity?
- **A09-Q05** `[Areas: infra-cicd, database-storage]` Are logs shipped off-host and properly backed up rather than stored only locally?
- **A09-Q06** `[Areas: infra-cicd, backend-api]` Are appropriate alerting thresholds and response escalation processes in place and effective so alerts are received and reviewed within a reasonable time?
- **A09-Q07** `[Areas: infra-cicd, backend-api]` Do penetration tests and scans by dynamic application security testing (DAST) tools (such as Burp or ZAP) trigger security alerts?
- **A09-Q08** `[Areas: infra-cicd, backend-api, auth-identity]` Can the application detect, escalate, and alert on active attacks in real-time or near real-time?
- **A09-Q09** `[Areas: backend-api, auth-identity, client-web, client-mobile, database-storage]` Are logging and alerting events protected from exposure to unauthorized users/attackers (cross-ref A01:2025) and stripped of sensitive information that should not be logged (such as PII, PHI, secrets, or tokens)?
- **A09-Q10** `[Areas: backend-api, infra-cicd, database-storage]` Is log data correctly encoded or neutralized before writing to prevent log injection or attacks on logging and monitoring systems?
- **A09-Q11** `[Areas: backend-api, client-web, client-mobile, database-storage]` Does the application properly capture and handle errors and exceptional conditions so the system is aware of errors and reliably logs problems (rather than swallowing exceptions)?
- **A09-Q12** `[Areas: infra-cicd, backend-api]` Are adequate, up-to-date alerting "use cases" defined to recognize special or anomalous attack situations?
- **A09-Q13** `[Areas: infra-cicd, backend-api]` Are alert rules tuned to avoid excessive false positives that overload the SOC team and cause critical alerts to be missed or delayed?
- **A09-Q14** `[Areas: infra-cicd]` Is there a complete, up-to-date response playbook for each alerting use case so detected alerts can be processed correctly?

## Official How to Prevent (Classified Fix Controls)
Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A09-P01** `[Areas: auth-identity, backend-api, database-storage]` Ensure all login, access control, and server-side input validation failures can be logged with sufficient user context to identify suspicious or malicious accounts and held for enough time to allow delayed forensic analysis.
- **A09-P02** `[Areas: auth-identity, backend-api]` Ensure that every part of your app that contains a security control is logged, whether it succeeds or fails.
- **A09-P03** `[Areas: backend-api, infra-cicd]` Ensure that logs are generated in a format that log management solutions can easily consume.
- **A09-P04** `[Areas: backend-api, infra-cicd]` Ensure log data is encoded correctly to prevent injections or attacks on the logging or monitoring systems.
- **A09-P05** `[Areas: database-storage, backend-api, infra-cicd]` Ensure all transactions have an audit trail with integrity controls to prevent tampering or deletion, such as append-only database tables or similar.
- **A09-P06** `[Areas: backend-api, database-storage]` Ensure all transactions that throw an error are rolled back and started over. Always fail closed.
- **A09-P07** `[Areas: backend-api, auth-identity, infra-cicd]` If your application or its users behave suspiciously, issue an alert. Create guidance for your developers on this topic so they can code against this or buy a system for this.
- **A09-P08** `[Areas: infra-cicd]` DevSecOps and security teams should establish effective monitoring and alerting use cases including playbooks such that suspicious activities are detected and responded to quickly by the Security Operations Center (SOC) team.
- **A09-P09** `[Areas: database-storage, backend-api, auth-identity]` Add 'honeytokens' as traps for attackers into your application e.g. into the database, data, as real and/or technical user identity. As they are not used in normal business, any access generates logging data that can be alerted with nearly no false positives.
- **A09-P10** `[Areas: infra-cicd, backend-api]` Behavior analysis and AI support could be optionally an additional technique to support low rates of false positives for alerts.
- **A09-P11** `[Areas: infra-cicd, backend-api]` Establish or adopt an incident response and recovery plan, such as National Institute of Standards and Technology (NIST) 800-61r2 or later. Teach your software developers what application attacks and incidents look like, so they can report them.
- **A09-P12** `[Areas: infra-cicd, backend-api]` Where appropriate, deploy application protection and log correlation tooling (such as the OWASP ModSecurity Core Rule Set, Elasticsearch/Logstash/Kibana (ELK) dashboards and alerting, or commercial observability tools) to detect, alert, and respond to or block attacks in close to real-time.

## Code & Config Evidence Signals
- **auth-identity / backend-api**: Auth, RBAC/access-control middleware, validation middleware, and payment/high-value transaction handlers missing structured audit log calls on failure (`CWE-223`, `CWE-778`); empty `catch` blocks swallowing errors; unescaped user input interpolated directly into log strings (`CWE-117`); logging `req.body`, passwords, JWTs, API keys, PII, or PHI (`CWE-532`).
- **database-storage**: Audit log tables allowing `UPDATE`/`DELETE` by the application role instead of append-only permissions; transaction wrappers lacking `ROLLBACK` on error.
- **client-web / client-mobile**: Client apps shipping debug/verbose logs containing tokens or PII, or exposing admin/audit endpoints in client-accessible UI.
- **infra-cicd**: Local-only file logging without centralized log forwarding/retention (ELK, SIEM, CloudWatch/GCP Logging); missing alert rules, thresholds, DAST/scanner detection rules, or incident response playbooks.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-117` Improper Output Neutralization for Logs
- `CWE-221` Information Loss or Omission
- `CWE-223` Omission of Security-relevant Information
- `CWE-532` Insertion of Sensitive Information into Log File
- `CWE-778` Insufficient Logging
