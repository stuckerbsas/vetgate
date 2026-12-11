# 6.19 Rules that never fire on real code

## Baseline and goal (written 2026-12-10, before any scan of this task)

- Baseline: nobody has counted hits per rule. Rule inventory: main 4490b27 has 124 rule ids (docs/rules tables plus
  the 5 code-only ids in repo.py / core.py); the pagos-68 work (uncommitted, wt-vetgate-pagos) adds the 12 low money
  rules of 6.8 (MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY, PAID_CALL_UNCAPPED, PAID_CALL_NO_CACHE, BALANCE_LOST_UPDATE,
  CLIENT_DISCOUNT_UNBOUNDED, REFUND_UNBOUNDED, CLIENT_BILLING_TERM, CURRENCY_MINOR_UNITS, PAYMENT_STATUS_UNCHECKED,
  WEBHOOK_REPLAY_CREDIT, CLIENT_QUANTITY_UNBOUNDED).
- Goal (meta): a list, not deletions. Every rule id with 0 hits on the 4 repos gets one mark:
  keep (security, rare by nature but valuable) / merge (duplicate of another rule) / remove-candidate.
  Start with the 12 money rules. No rule is deleted or changed in v1 (removal needs the owner's OK).
- Optional: `vetgate rules usage <report.json...>` prints hits per rule, with a test.
- Scan: `--focus all --min-severity low --format json --no-config --no-baseline --offline`, no `--include-tests`,
  one repo at a time: Project Kryoss (read-only), wt-ruido13/BookStack, Ghost, server (bitwarden).

## How it was measured

- Code scanned with: a frozen copy of the pagos-68 work (main 4490b27 + the uncommitted 6.8 money rules, from
  wt-vetgate-pagos) in `C:\Users\Feder\wt-p619-work\snap`, so the 12 money rules count too. Raw reports:
  `C:\Users\Feder\wt-p619-work\out\*.json`; rule id list: `wt-p619-work\known.txt` (136 ids = docs/rules tables of
  main + branch, plus code-only DUPLICATE_HELPER, HELPER_GRAB_BAG, UNUSED_HELPER, REINVENTED_STDLIB,
  IGNORE_WITHOUT_REASON). Checks: no id seen in the reports is missing from the list; every rule id named in
  fixtures (`EXPECT:` / `FIXTURE-RULES:`) and tests of both trees is in the list (`wt-p619-work\fx.py`).
- Public scans are complete: files and medium+ match 1.3 (bitwarden 5,416 / 15, Ghost 4,906 / 8,
  BookStack 1,988 / 6; one more file each), 0 unreadable files.
- Command per repo: `vetgate <repo> --focus all --min-severity low --format json --no-config --no-baseline --offline`.
  All 4 exit 0, empty stderr. Times: Kryoss 6242 s, BookStack 171 s, Ghost 656 s, bitwarden/server 352 s.
- Table made with the new helper:
  `vetgate rules usage out\kryoss.json out\BookStack.json out\Ghost.json out\server.json --known known.txt`.
- Project Kryoss git status identical before and after (read-only).

## Result

- 136 ids = 124 in main + 12 money rules only in the unmerged 6.8 work.
- **76 of 136 rule ids fire at least once; 60 never fire** on the 4 repos.
- 3 more fire **only inside agent copies kept in Project Kryoss** (`.runner-wt`, `.fix-wt`, `_to_delete`, not real
  code): CMD_INJ 3, DB_NO_PRIMARY_KEY 1, CLIENT_BILLING_TERM 1. On real code: **73 fire, 63 never fire**.
  Marks for these 3: CMD_INJ keep (security), DB_NO_PRIMARY_KEY keep (fires on Kryoss code, just an older copy),
  CLIENT_BILLING_TERM merge -> CLIENT_TRUSTED_PRICE (same family as the money merges below).
- Money rules (6.8), real code: 3 of 12 fire (CHARGE_NO_IDEMPOTENCY 4, CURRENCY_MINOR_UNITS 2, MONEY_FLOAT 1, all in
  Ghost / bitwarden); 9 never fire (8 below + CLIENT_BILLING_TERM).

## The 60 rules with 0 hits, marked

Marks: keep = security, rare by nature but valuable; merge = duplicate of another rule (target named);
remove? = candidate to remove (needs owner OK); keep* = cannot fire in this measure (opt-in / tests skipped), not evidence.
Merge targets are judged from the rule docs (what each flags), not from rules firing together.

### Money rules of 6.8 (8 of 12 at 0)

| Rule | Mark | Why |
|---|---|---|
| PAID_CALL_UNCAPPED | merge -> PAID_API_UNBOUNDED | same idea (paid call in a loop / per request without cap); both at 0 |
| PAID_CALL_NO_CACHE | remove? | low cost advice, geocoding only, no real repo uses it |
| PAYMENT_STATUS_UNCHECKED | merge -> PAYMENT_WEBHOOK_UNVERIFIED | both are "order marked paid without checking the provider" |
| REFUND_UNBOUNDED | merge -> CLIENT_TRUSTED_PRICE | client-sent money value used as is |
| CLIENT_DISCOUNT_UNBOUNDED | merge -> CLIENT_TRUSTED_PRICE | same family |
| CLIENT_QUANTITY_UNBOUNDED | merge -> CLIENT_TRUSTED_PRICE | same family |
| BALANCE_LOST_UPDATE | keep | money race, rare in public repos, loses money when it happens |
| WEBHOOK_REPLAY_CREDIT | keep | replayed webhook credits twice: money loss |


### Security, kept (rare by nature)

| Rule | Mark |
|---|---|
| CODE_INJECTION, INSECURE_DESERIALIZATION, LDAP_INJ, NOSQL_INJ, XPATH_INJ, XXE, PATH_TRAVERSAL, REGEX_INJECTION | keep |
| CORS_PERMISSIVE, CSRF_MISSING, JWT_VALIDATION_DISABLED, JWT_HTTPS_METADATA_DISABLED, WEAK_CRYPTO | keep |
| WEBSHELL_PATTERN, UNSAFE_FILE_UPLOAD, MASS_ASSIGNMENT_ROLE, IDOR_UNSCOPED_LOOKUP, LOG_SENSITIVE_DATA | keep |
| LLM_OUTPUT_TO_SINK, GHA_SCRIPT_INJECTION, GHA_PERMISSIONS_BROAD, DOCKER_PRIVILEGED | keep |
| CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED, COUPON_REUSE_RACE, PAID_API_UNBOUNDED | keep |
| SECURITY_HEADER_DISABLED, SECURITY_HEADER_MISSING, DEV_EXCEPTION_PAGE_UNGUARDED | keep |
| WEBSERVER_DEBUG_ERRORS, DIR_LISTING, OPEN_PROXY, PATH_TRAVERSAL, ROOT_OPEN, SESSION_IN_URL, STATUS_EXPOSED, TRACE_ENABLED, VALIDATION_DISABLED, VERSION_DISCLOSURE, WEAK_TLS (11) | keep: real configs were scanned (bitwarden `util/Nginx/nginx.conf`, BookStack `public/.htaccess`, `public/uploads/.htaccess`, `public/web.config`; rescanned alone: 0 findings). They are just well configured |

### Merge

| Rule | Into | Why |
|---|---|---|
| DB_COUPON_NO_UNIQUE | COUPON_REUSE_RACE | same bug (coupon used twice), seen from the schema side |
| WEBSERVER_CORS_WILDCARD | CORS_PERMISSIVE | same problem, server config instead of code |
| WEBSERVER_HARDCODED_KEY | CONFIG_HARDCODED_SECRET | literal key in config |
| THREAD_SLEEP_IN_ASYNC | SYNC_OVER_ASYNC | both "blocks a thread inside async"; SYNC_OVER_ASYNC fires 31 times |

### Candidates to remove (owner decides)

| Rule | Why |
|---|---|
| THROW_EX_RESETS_STACK | the C# compiler analyzers (CA2200) already warn; low |
| PROCESS_EXIT_IN_HANDLER | low Node practice rule, never seen in Ghost (the only big JS repo) |
| DOCKER_ADD_REMOTE_URL | low, never seen; ADD url is rare in modern Dockerfiles |
| UNBOUNDED_EXPORT | low heuristic, never seen; IDOR_UNSCOPED_LOOKUP covers the access side |
| ASYNC_VOID | low practice rule; 0 in two big C# repos (Kryoss, bitwarden). Real crash bug, so a weak candidate |

### Cannot fire in this measure (keep*, not evidence)

| Rule | Why |
|---|---|
| DEPENDENCY_VULNERABLE | focus `deps` is opt-in and not part of `all` (it uses the network); also `--offline` |
| IGNORE_WITHOUT_REASON | only with `--strict-ignores` |
| TEST_WEAKENED | test files only; the scan skipped tests (no `--include-tests`, same as 1.3) |

## Gaps

- Kryoss scan includes agent copies: Project Kryoss has `.runner-wt` (16,700 findings), `.fix-wt` (3,770),
  `_to_delete` (78), `.tck-verify` (1). 10,070 files scanned instead of ~3,900; 20,549 of the 27,576 Kryoss
  findings are in copies; medium+ 5 (1.3 on a clean copy: 0). vetgate skips `.worktrees` / `worktrees` but not
  these names, and the scan took 6242 s (1526 s in 1.3). Possible task: skip `.*-wt` agent copies.
- 4 repos only, 3 languages + config. 0 hits = "not seen here", not "useless". Security rules stay.
- Measured with the 6.8 branch code, not plain main (main has no money rules). The 6.8 notes say medium+ is
  identical to main on these repos.
- Hits are not checked for true/false; a rule with hits can still be noise (e.g. DEPENDENCY_UNPINNED 16,749,
  DUPLICATE_HELPER 3,881, HIGH_COMPLEXITY 2,693). That is a different task (noisy rules, not dead rules).
- No rule was deleted or changed.

## Full table (hits per rule)

```
rule                           total  kryoss  BookStack  Ghost  server
DEPENDENCY_UNPINNED            16749   16749          0      0       0
DUPLICATE_HELPER                3881    3167          6    675      33
HIGH_COMPLEXITY                 2693    2001         74    520      98
OVERLONG_METHOD                 1800    1330         47    273     150
DEBUG_CONSOLE_OUTPUT            1013     730          1    208      74
MIGRATION_DESTRUCTIVE            975     933          0      0      42
EMPTY_CATCH_BLOCK                660     639          2     12       7
OVERLONG_FILE                    633     392         21    165      55
ASYNC_NO_TRY_CATCH               518     163          0      0     355
DEEP_NESTING                     377     286         23     57      11
QUERY_IN_LOOP                    233     170         29     30       4
DB_FK_NO_INDEX                   225     199          0      0      26
SQL_INJ                          218      13          0      7     198
LINEAR_LOOKUP_IN_LOOP            215      90         13    100      12
CLICK_NO_KEYBOARD                167      66          0    101       0
SELF_RECURSION                   153      35         34     72      12
DB_NULLABLE_KEY_COLUMN           146     111          0      0      35
XSS_RAW_HTML                     133       2         36     95       0
DISPOSABLE_NOT_DISPOSED          131     107          0      0      24
UNUSED_HELPER                    119       5         94     15       5
LOG_INTERPOLATION                 95      73          0      0      22
REINVENTED_STDLIB                 93      49          5     39       0
HTTPCLIENT_PER_CALL               81      79          0      0       2
EXCEPTION_DETAILS_IN_RESPONSE     61      36          5      6      14
SECURITY_BYPASS_TODO              57       4          2     12      39
NOT_IMPLEMENTED_STUB              51       0          0      4      47
GHA_ACTION_UNPINNED               41       0          0      0      41
ENDPOINT_NO_AUTH                  39       0          0      0      39
PROMISE_WITHOUT_CATCH             31       0         22      9       0
SYNC_OVER_ASYNC                   31      24          0      0       7
IMG_NO_ALT                        28       0          0     28       0
REDOS                             27      25          0      2       0
IMPORT_NOT_DECLARED               21       2         12      6       1
FIRE_AND_FORGET_TASK              18      17          0      0       1
LOOP_INVARIANT_WORK               17       0          1     15       1
HELPER_GRAB_BAG                   14       2          4      7       1
SCRIPT_NO_SRI                     14      14          0      0       0
CONFIG_HARDCODED_SECRET           10       4          3      0       3
DB_PLAINTEXT_SENSITIVE_COLUMN     10       8          0      0       2
DOCKER_RUNS_AS_ROOT               10       0          2      6       2
GATE_BYPASS                       10       0         10      0       0
TEST_STUB_LEAK                    10       1          5      2       2
PROTOTYPE_POLLUTION                9       0          0      9       0
CERT_VALIDATION_DISABLED           8       7          0      0       1
STRING_CONCAT_IN_LOOP              8       8          0      0       0
DB_LIST_IN_COLUMN                  7       6          0      0       1
DB_RLS_MISSING                     6       5          0      0       1
DOCKER_IMAGE_LATEST                6       0          1      0       5
NESTED_LOOP_SAME_COLLECTION        6       1          0      5       0
SYNC_IO_IN_HANDLER                 6       5          0      1       0
AUTH_NO_RATE_LIMIT                 5       0          0      0       5
DOCKER_DB_PORT_EXPOSED             5       0          0      0       5
ENV_FILE_NOT_GITIGNORED            5       2          0      3       0
HARDCODED_SECRET                   5       2          0      2       1
CHARGE_NO_IDEMPOTENCY              4       0          0      4       0
DEPRECATED_BUFFER_CTOR             4       0          0      4       0
ENV_GITIGNORE_GAP                  4       1          1      1       1
SSRF                               4       4          0      0       0
CMD_INJ                            3       3          0      0       0
GHA_PR_TARGET_CHECKOUT             3       0          0      0       3
COUNT_INSTEAD_OF_ANY               2       2          0      0       0
CURRENCY_MINOR_UNITS               2       0          0      2       0
GC_COLLECT                         2       2          0      0       0
ADMIN_ROUTE_NO_ROLE                1       0          0      0       1
ASYNC_PROMISE_EXECUTOR             1       0          0      1       0
AUTH_BYPASS_PATTERN                1       0          0      1       0
BROAD_CATCH_SILENT_RETURN          1       0          0      1       0
CLIENT_BILLING_TERM                1       1          0      0       0
DB_EXCESSIVE_GRANT                 1       0          1      0       0
DB_NO_PRIMARY_KEY                  1       1          0      0       0
DB_REPEATED_COLUMNS                1       0          0      0       1
DOCKER_CURL_PIPE_SH                1       0          0      0       1
INSECURE_COOKIE                    1       0          0      1       0
INSECURE_RANDOM                    1       0          0      1       0
MONEY_FLOAT                        1       0          0      0       1
OPEN_REDIRECT                      1       0          1      0       0
ASYNC_VOID                         0       0          0      0       0
BALANCE_LOST_UPDATE                0       0          0      0       0
CLIENT_DISCOUNT_UNBOUNDED          0       0          0      0       0
CLIENT_QUANTITY_UNBOUNDED          0       0          0      0       0
CLIENT_TRUSTED_PRICE               0       0          0      0       0
CODE_INJECTION                     0       0          0      0       0
CORS_PERMISSIVE                    0       0          0      0       0
COUPON_REUSE_RACE                  0       0          0      0       0
CSRF_MISSING                       0       0          0      0       0
DB_COUPON_NO_UNIQUE                0       0          0      0       0
DEPENDENCY_VULNERABLE              0       0          0      0       0
DEV_EXCEPTION_PAGE_UNGUARDED       0       0          0      0       0
DOCKER_ADD_REMOTE_URL              0       0          0      0       0
DOCKER_PRIVILEGED                  0       0          0      0       0
GHA_PERMISSIONS_BROAD              0       0          0      0       0
GHA_SCRIPT_INJECTION               0       0          0      0       0
IDOR_UNSCOPED_LOOKUP               0       0          0      0       0
IGNORE_WITHOUT_REASON              0       0          0      0       0
INSECURE_DESERIALIZATION           0       0          0      0       0
JWT_HTTPS_METADATA_DISABLED        0       0          0      0       0
JWT_VALIDATION_DISABLED            0       0          0      0       0
LDAP_INJ                           0       0          0      0       0
LLM_OUTPUT_TO_SINK                 0       0          0      0       0
LOG_SENSITIVE_DATA                 0       0          0      0       0
MASS_ASSIGNMENT_ROLE               0       0          0      0       0
NOSQL_INJ                          0       0          0      0       0
PAID_API_UNBOUNDED                 0       0          0      0       0
PAID_CALL_NO_CACHE                 0       0          0      0       0
PAID_CALL_UNCAPPED                 0       0          0      0       0
PATH_TRAVERSAL                     0       0          0      0       0
PAYMENT_STATUS_UNCHECKED           0       0          0      0       0
PAYMENT_WEBHOOK_UNVERIFIED         0       0          0      0       0
PROCESS_EXIT_IN_HANDLER            0       0          0      0       0
REFUND_UNBOUNDED                   0       0          0      0       0
REGEX_INJECTION                    0       0          0      0       0
SECURITY_HEADER_DISABLED           0       0          0      0       0
SECURITY_HEADER_MISSING            0       0          0      0       0
TEST_WEAKENED                      0       0          0      0       0
THREAD_SLEEP_IN_ASYNC              0       0          0      0       0
THROW_EX_RESETS_STACK              0       0          0      0       0
UNBOUNDED_EXPORT                   0       0          0      0       0
UNSAFE_FILE_UPLOAD                 0       0          0      0       0
WEAK_CRYPTO                        0       0          0      0       0
WEBHOOK_REPLAY_CREDIT              0       0          0      0       0
WEBSERVER_CORS_WILDCARD            0       0          0      0       0
WEBSERVER_DEBUG_ERRORS             0       0          0      0       0
WEBSERVER_DIR_LISTING              0       0          0      0       0
WEBSERVER_HARDCODED_KEY            0       0          0      0       0
WEBSERVER_OPEN_PROXY               0       0          0      0       0
WEBSERVER_PATH_TRAVERSAL           0       0          0      0       0
WEBSERVER_ROOT_OPEN                0       0          0      0       0
WEBSERVER_SESSION_IN_URL           0       0          0      0       0
WEBSERVER_STATUS_EXPOSED           0       0          0      0       0
WEBSERVER_TRACE_ENABLED            0       0          0      0       0
WEBSERVER_VALIDATION_DISABLED      0       0          0      0       0
WEBSERVER_VERSION_DISCLOSURE       0       0          0      0       0
WEBSERVER_WEAK_TLS                 0       0          0      0       0
WEBSHELL_PATTERN                   0       0          0      0       0
XPATH_INJ                          0       0          0      0       0
XXE                                0       0          0      0       0
76 rules with hits, 60 with 0
```
