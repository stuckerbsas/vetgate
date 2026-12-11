# Benchmark result: vetgate 0.14.0

- Cases: 842 (manifest sha256 `223b6a0b3a99`)
- Counted as a detection / false alarm: findings at level `warning` or above (SARIF levels: note < warning < error; vetgate low = note, medium = warning, high = error)
- Matching: case folder + CWE (not tool rule ids); see benchmark/README.md

**Total:** detection 73% (349/476), false alarms 2% (6/366).
Any level (note and above): detection 95%, false alarms 4%.

## Per language

| Language | Vulnerable | Detected | Detection | Safe | False alarms | FA rate | Detection (any level) | FA rate (any level) |
|---|---|---|---|---|---|---|---|---|
| config | 26 | 17 | 65% | 24 | 0 | 0% | 96% | 4% |
| csharp | 148 | 108 | 73% | 113 | 1 | 1% | 95% | 3% |
| github-actions | 16 | 10 | 62% | 12 | 0 | 0% | 100% | 0% |
| javascript | 141 | 99 | 70% | 108 | 4 | 4% | 91% | 6% |
| php | 133 | 105 | 79% | 100 | 1 | 1% | 96% | 3% |
| sql | 12 | 10 | 83% | 9 | 0 | 0% | 100% | 0% |

## Per category

| Category | CWE | Vulnerable | Detected | Detection | Safe | False alarms | Detection (any level) |
|---|---|---|---|---|---|---|---|
| Path traversal | CWE-22 | 12 | 12 | 100% | 9 | 1 | 100% |
| OS command injection | CWE-78 | 12 | 11 | 92% | 9 | 0 | 100% |
| Cross-site scripting | CWE-79 | 12 | 10 | 83% | 9 | 0 | 100% |
| SQL injection | CWE-89 | 12 | 12 | 100% | 9 | 0 | 100% |
| LDAP injection | CWE-90 | 4 | 4 | 100% | 3 | 0 | 100% |
| Code injection | CWE-94 | 7 | 7 | 100% | 6 | 0 | 100% |
| Webshell / request-driven code execution | CWE-94 | 12 | 12 | 100% | 9 | 0 | 100% |
| Workflow script injection | CWE-94 | 4 | 4 | 100% | 3 | 0 | 100% |
| Error details in response | CWE-209 | 12 | 9 | 75% | 9 | 0 | 92% |
| Debug error page exposed | CWE-215 | 4 | 0 | 0% | 3 | 0 | 100% |
| Broad workflow permissions | CWE-250 | 4 | 2 | 50% | 3 | 0 | 100% |
| Container runs as root | CWE-250 | 4 | 4 | 100% | 3 | 0 | 100% |
| Privileged container | CWE-250 | 4 | 4 | 100% | 3 | 0 | 100% |
| Authentication bypass shortcut | CWE-287 | 4 | 4 | 100% | 3 | 0 | 100% |
| Certificate validation disabled | CWE-295 | 12 | 12 | 100% | 9 | 0 | 100% |
| Missing authentication | CWE-306 | 8 | 0 | 0% | 6 | 0 | 100% |
| Login without rate limiting | CWE-307 | 11 | 0 | 0% | 9 | 0 | 82% |
| Plaintext sensitive column | CWE-312 | 4 | 3 | 75% | 3 | 0 | 100% |
| JWT metadata over cleartext | CWE-319 | 4 | 4 | 100% | 3 | 0 | 100% |
| Weak cryptography | CWE-327 | 22 | 21 | 95% | 15 | 0 | 95% |
| Insecure randomness | CWE-330 | 12 | 12 | 100% | 9 | 0 | 100% |
| Unverified payment webhook | CWE-345 | 16 | 14 | 88% | 12 | 0 | 88% |
| JWT validation disabled | CWE-347 | 12 | 12 | 100% | 9 | 0 | 100% |
| Cross-site request forgery | CWE-352 | 8 | 2 | 25% | 8 | 0 | 100% |
| Missing subresource integrity | CWE-353 | 4 | 1 | 25% | 3 | 0 | 100% |
| Coupon redemption race | CWE-362 | 15 | 15 | 100% | 11 | 0 | 100% |
| Unrestricted file upload | CWE-434 | 12 | 11 | 92% | 8 | 0 | 100% |
| Client-controlled price | CWE-472 | 16 | 11 | 69% | 12 | 0 | 81% |
| Pipe-to-shell install | CWE-494 | 4 | 3 | 75% | 3 | 0 | 75% |
| Remote download without integrity check | CWE-494 | 4 | 0 | 0% | 3 | 0 | 100% |
| Unsafe deserialization | CWE-502 | 8 | 7 | 88% | 6 | 0 | 88% |
| Sensitive data in logs | CWE-532 | 12 | 10 | 83% | 9 | 0 | 83% |
| Env file not git-ignored | CWE-540 | 5 | 1 | 20% | 6 | 0 | 100% |
| Open redirect | CWE-601 | 12 | 12 | 100% | 9 | 1 | 100% |
| XML external entity | CWE-611 | 8 | 8 | 100% | 6 | 0 | 100% |
| Insecure cookie flags | CWE-614 | 24 | 16 | 67% | 15 | 1 | 96% |
| Insecure direct object reference | CWE-639 | 12 | 0 | 0% | 9 | 0 | 83% |
| XPath injection | CWE-643 | 4 | 4 | 100% | 3 | 0 | 100% |
| Database port exposed | CWE-668 | 4 | 4 | 100% | 3 | 0 | 100% |
| Missing security headers | CWE-693 | 4 | 0 | 0% | 4 | 0 | 100% |
| Security headers disabled | CWE-693 | 3 | 0 | 0% | 2 | 0 | 100% |
| Regex injection | CWE-730 | 4 | 4 | 100% | 3 | 0 | 100% |
| Excessive database grant | CWE-732 | 4 | 4 | 100% | 3 | 0 | 100% |
| Unbounded data export | CWE-770 | 11 | 0 | 0% | 9 | 0 | 91% |
| Hardcoded credentials | CWE-798 | 7 | 6 | 86% | 12 | 1 | 86% |
| Unpinned GitHub Action | CWE-829 | 4 | 0 | 0% | 3 | 0 | 100% |
| Untrusted checkout in pull_request_target | CWE-829 | 4 | 4 | 100% | 3 | 0 | 100% |
| Admin route without role check | CWE-862 | 12 | 0 | 0% | 9 | 0 | 83% |
| Row-level security missing | CWE-862 | 4 | 3 | 75% | 3 | 0 | 100% |
| Mass assignment | CWE-915 | 12 | 11 | 92% | 9 | 1 | 100% |
| Server-side request forgery | CWE-918 | 12 | 12 | 100% | 9 | 1 | 100% |
| Permissive CORS | CWE-942 | 12 | 9 | 75% | 9 | 0 | 75% |
| NoSQL injection | CWE-943 | 8 | 7 | 88% | 6 | 0 | 88% |
| Prototype pollution | CWE-1321 | 4 | 2 | 50% | 3 | 0 | 50% |
| Regex denial of service | CWE-1333 | 7 | 7 | 100% | 6 | 0 | 100% |
| LLM output reaches a sink | CWE-1426 | 4 | 2 | 50% | 3 | 0 | 100% |

Location check: among detected vulnerable cases that carry a sink line, 98% have a matching finding within +-3 lines of it.

## Tool rules without a CWE (cannot match any case; map them with --rule-map)

- `ASYNC_NO_TRY_CATCH`: 97 findings
- `SYNC_IO_IN_HANDLER`: 10 findings
- `DEBUG_CONSOLE_OUTPUT`: 6 findings
- `DISPOSABLE_NOT_DISPOSED`: 5 findings
- `HTTPCLIENT_PER_CALL`: 4 findings
- `UNUSED_HELPER`: 3 findings
- `QUERY_IN_LOOP`: 2 findings
- `DB_NO_PRIMARY_KEY`: 1 findings
- `LOG_INTERPOLATION`: 1 findings
- `SELF_RECURSION`: 1 findings

## Compared with m63/bench-base.json
- detection 73% -> 73%, false alarms 2% -> 2%; 0 case(s) changed
