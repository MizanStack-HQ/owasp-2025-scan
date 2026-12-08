---
id: A05:2025
title: A05:2025 Injection
source_url: https://top10.owasp.org/2025/A05_2025-Injection/
applicable_areas: [client-web, client-mobile, backend-api, database-storage, auth-identity, infra-cicd]
license: CC-BY-SA-4.0 (derived from OWASP Top 10:2025, https://top10.owasp.org/2025/)
---

# A05:2025 Injection

Source: https://top10.owasp.org/2025/A05_2025-Injection/

## Official Overview
An injection vulnerability is an application flaw that allows untrusted user input to be sent to an interpreter (e.g., a browser, database, or command line) and causes the interpreter to execute parts of that input as commands. Common injection types include SQL, NoSQL, OS command, ORM, LDAP, EL/OGNL, and XSS (note: LLM prompt injection is covered separately in OWASP LLM01:2025). Detection combines source code review with automated testing (SAST, DAST, IAST, and fuzzing) of parameters, headers, URLs, cookies, JSON, SOAP, and XML inputs.

## Diagnostic Questions (OWASP Top 10:2025)
Evaluate every question that applies to the assigned repo area and return `FAIL`, `PARTIAL`, `PASS`, `NEEDS_RUNTIME_CHECK`, or `N/A` with `file:line` evidence.

- **A05-Q01** `[Areas: backend-api, client-web, client-mobile, auth-identity, database-storage]` Is user-supplied data left unvalidated, unfiltered, or unsanitized by the application (across parameters, headers, URLs, cookies, JSON, SOAP, or XML inputs)?
- **A05-Q02** `[Areas: backend-api, database-storage, client-web, infra-cicd]` Are dynamic queries or non-parameterized calls without context-aware escaping used directly in an interpreter (e.g., SQL, NoSQL, OS command, LDAP, XPath, EL/OGNL, or browser HTML/DOM)?
- **A05-Q03** `[Areas: backend-api, database-storage]` Is unsanitized data used within object-relational mapping (ORM) search parameters (such as HQL, raw filter/order clauses, or query builders) to extract additional, sensitive records?
- **A05-Q04** `[Areas: backend-api, database-storage, infra-cicd, auth-identity]` Is potentially hostile data directly used or concatenated such that the SQL or command contains both the structure and malicious data in dynamic queries, commands, or stored procedures?

## Official How to Prevent (Classified Fix Controls)
The best means to prevent injection requires keeping data separate from commands and queries. When it is not possible to separate the data from commands, reduce threats using input validation and context-specific escaping; however, warning: these techniques involve parsing and escaping complex strings, making them error-prone and not robust in the face of minor changes to the underlying system.

Map every `FAIL` or `PARTIAL` finding to the exact applicable control IDs below when writing recommended fixes.

- **A05-P01** `[Areas: backend-api, database-storage, auth-identity]` The preferred option is to use a safe API, which avoids using the interpreter entirely, provides a parameterized interface, or migrates to Object Relational Mapping Tools (ORMs). Note: Even when parameterized, stored procedures can still introduce SQL injection if PL/SQL or T-SQL concatenates queries and data or executes hostile data with `EXECUTE IMMEDIATE` or `exec()`.
- **A05-P02** `[Areas: backend-api, client-web, client-mobile, auth-identity]` Use positive server-side input validation. This is not a complete defense as many applications require special characters, such as text areas or APIs for mobile applications.
- **A05-P03** `[Areas: backend-api, database-storage, client-web, infra-cicd]` For any residual dynamic queries, escape special characters using the specific escape syntax for that interpreter. Note: SQL structures such as table names, column names, and so on cannot be escaped, and thus user-supplied structure names are dangerous. This is a common issue in report-writing software.

## Code & Config Evidence Signals
- `client-web`: DOM XSS sinks (`dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function`, `v-html`, Angular `bypassSecurityTrust*`), unencoded template interpolation, `javascript:` URLs in `href`/`src`.
- `client-mobile`: WebView `loadUrl`/`evaluateJavascript` with untrusted strings, raw SQLite string concatenation (`rawQuery("SELECT ... " + input)`), unvalidated deep-link parameters passed to local queries or intents.
- `backend-api`: String concatenation or template literals in SQL/HQL/NoSQL queries (`$where`, `$regex`, unvalidated query objects), OS command execution (`exec`, `execSync`, `shell=True`, `Runtime.exec`, `ProcessBuilder`), dynamic code evaluation (`eval`, `Function`, `vm`), unsafe reflection (`Class.forName` / dynamic imports from user input), LDAP/XPath/template injection (`render_template_string`), CRLF/header splitting, SAST/DAST/IAST missing in CI.
- `database-storage`: Stored procedures (PL/SQL, T-SQL, PL/pgSQL) using `EXECUTE IMMEDIATE`, `EXEC()`, or `EXECUTE format(...)` with concatenated inputs; dynamic `ORDER BY`/table/column names in SQL migrations, views, or report queries.
- `auth-identity`: Unparameterized LDAP filters or SQL lookup queries in login/username/password-reset/tenant-resolution paths, user-controlled claim/header values concatenated into auth queries or response headers.
- `infra-cicd`: CI/CD workflow scripts (`run:`) interpolating untrusted PR titles, branch names, or commit messages directly in shell commands (`${{ github.event.pull_request.title }}`), missing SAST/DAST/IAST checks in pipelines.

## Mapped CWEs (OWASP Top 10:2025)
- `CWE-20` Improper Input Validation
- `CWE-74` Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')
- `CWE-76` Improper Neutralization of Equivalent Special Elements
- `CWE-77` Improper Neutralization of Special Elements used in a Command ('Command Injection')
- `CWE-78` Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
- `CWE-79` Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')
- `CWE-80` Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)
- `CWE-83` Improper Neutralization of Script in Attributes in a Web Page
- `CWE-86` Improper Neutralization of Invalid Characters in Identifiers in Web Pages
- `CWE-88` Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')
- `CWE-89` Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
- `CWE-90` Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')
- `CWE-91` XML Injection (aka Blind XPath Injection)
- `CWE-93` Improper Neutralization of CRLF Sequences ('CRLF Injection')
- `CWE-94` Improper Control of Generation of Code ('Code Injection')
- `CWE-95` Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')
- `CWE-96` Improper Neutralization of Directives in Statically Saved Code ('Static Code Injection')
- `CWE-97` Improper Neutralization of Server-Side Includes (SSI) Within a Web Page
- `CWE-98` Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')
- `CWE-99` Improper Control of Resource Identifiers ('Resource Injection')
- `CWE-103` Struts: Incomplete validate() Method Definition
- `CWE-104` Struts: Form Bean Does Not Extend Validation Class
- `CWE-112` Missing XML Validation
- `CWE-113` Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Response Splitting')
- `CWE-114` Process Control
- `CWE-115` Misinterpretation of Output
- `CWE-116` Improper Encoding or Escaping of Output
- `CWE-129` Improper Validation of Array Index
- `CWE-159` Improper Handling of Invalid Use of Special Elements
- `CWE-470` Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')
- `CWE-493` Critical Public Variable Without Final Modifier
- `CWE-500` Public Static Field Not Marked Final
- `CWE-564` SQL Injection: Hibernate
- `CWE-610` Externally Controlled Reference to a Resource in Another Sphere
- `CWE-643` Improper Neutralization of Data within XPath Expressions ('XPath Injection')
- `CWE-644` Improper Neutralization of HTTP Headers for Scripting Syntax
- `CWE-917` Improper Neutralization of Special Elements used in an Expression Language Statement ('Expression Language Injection')
