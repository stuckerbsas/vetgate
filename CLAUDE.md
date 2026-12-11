# vetgate: project guide for coding agents

## What this is

A fast, local, deterministic security and quality gate for code written or changed by LLM coding agents.
It is a pre-filter: cheap rules catch the obvious issues in milliseconds, and the agent (or a human) keeps
the reasoning about business logic. Every finding explains itself with `source` (where the data comes from),
`guard` (the missing control), `sink` (where it lands) and `reason` (why that is exploitable).

- Repo: https://github.com/stuckerbsas/vetgate (public, MIT). PyPI: `pip install vetgate`.
- Status (0.12.0 on PyPI and npm): C#, Node.js / TypeScript, PHP, HTML/Vue/Svelte markup, GitHub Actions, config / Docker / web servers.
- Direction: the gate for agent-written code first, with SAST depth underneath. Target per language, measured against
  CodeQL's test cases plus one independent benchmark: 85% recall at 90%+ precision (medium/high). At 0.12.0:
  C# 93% / 90%, JS 70% / 92%. A measurement of the misses showed under 1% need another file, so the roadmap order
  is: single-file gaps (JS to 80%+), engine fixes that also serve deep mode (methods by class, object state,
  callbacks), a cross-file exam (`benchmark/apps`), deep mode (C#, JS), Python, Go, Java/Kotlin, secrets / IaC,
  learned layer (`training/`).
- `benchmark/`: public tool-neutral cases plus a SARIF scorer (`benchmark/score.py`), and known-vulnerability lists
  for real vulnerable apps (`benchmark/apps`). `training/`: dataset pipeline for the learned layer; data stays
  out of git.
- Every pack implements the shared baseline in `docs/rules/baseline.md`; new packs start from that list.

## Roadmap (follow it)

- Work follows the maintainer's roadmap. It lives outside the repo (it names private projects): its path is the
  `roadmap` key of the gitignored `vetgate.local.json`. Read it before choosing what to do next.
- Every task in it carries a **% done** and an **approval** status (approved / pending). Update the % when a task
  moves, in the same session.
- Start only approved tasks. New work that is not on the roadmap is added as pending first and waits for approval.
- Each task keeps its baseline, target and limits written before it runs; do not change them after seeing results.

## Principles (do not break)

1. **Low noise beats coverage.** Medium/high findings must be close to 0 false positives on real code.
   Anything noisy goes to `low` (reported, never blocks).
2. **Two modes: single-file in the hooks, cross-file in deep (planned).** Today taint is tracked per method/lambda
   and through private/static helpers *in the same file*. The post-edit hook, `--diff` and `--files-from` stay
   single-file and instant, always. The planned `deep` mode (full scans and CI only) follows data across files
   through per-file summaries (what each function propagates, sanitizes or sinks); new packs are written against
   that contract. Principle 1 holds in deep mode too. Business logic (IDOR, tenant isolation) is reported only
   as `low` candidates; the learned layer (principle 6) may confirm them. Until deep ships, the only repo-wide checks are
   the helper rules in `vetgate/repo.py` (full scans with `--focus quality`, never in the hooks or `--diff`) and the
   project walk of `vetgate/projectfacts.py` / `globallimit.py` behind the absence rules (CSRF_MISSING, SECURITY_HEADER_MISSING,
   AUTH_NO_RATE_LIMIT): full scan and pre-commit only. In the post-edit hook and `--diff` / `--files-from` only the touched file is read,
   so an absence rule stays silent unless that file is itself the config file it evaluates (Program.cs / app.js).
3. **Every rule needs a fixture and a false-positive check.** Write the fixture first (vulnerable and safe
   cases side by side), then the rule, then `run_fixtures.py` must be all green, including 0 medium+ findings
   on the real-codebase targets.
4. **Isolation by language + focus.** Each language pack owns its parsing; focuses are `security`, `debug`,
   `quality`, `practices` and `performance`. `vetgate/perf.py` is the shared walk for the structure metrics
   (DEEP_NESTING, HIGH_COMPLEXITY: focus quality) and the loop rules (focus performance). Default thresholds
   live only in `vetgate/thresholds.py`.
5. **English only** in code, comments, CLI flags, fixtures and docs.
6. **No ML in the default path.** The old GGNN experiment was removed (it was trained on synthetic
   JavaScript). The learned second layer is our own small local model, opt-in, trained on real labeled cases
   from the case log. It ranks findings and confirms `low` candidates; it never deletes a finding, never changes
   a rule without a person approving it, and never sends code anywhere.
7. **Privacy.** Nothing is ever sent automatically. The case log is local, and `vetgate report` only
   prepares an issue for the user to review. Never store or export secrets, so snippets must fail closed.
   The only network call is the opt-in `deps` focus (OSV.dev: ecosystem, name, version only); it is never part of
   `all` and never runs in the hooks.

## Layout

```
vetgate/cli.py          CLI: targets, --focus, --lang, --diff, --files-from, formats, exit codes; `report`/`feedback` subcommands
vetgate/init.py         `vetgate init`: graph + dupes index, git hooks, .git/info/exclude, Claude hooks, .mcp.json, skill (vetgate/skill/SKILL.md); idempotent
vetgate/core.py         finding schema (make_finding), severities, suppressions (vetgate-ignore), finalize, diff/file selection, text/compact/SARIF
vetgate/hook.py         Claude Code PostToolUse hook (`vetgate-hook`): medium+ anywhere, low only on changed lines; silent when clean
vetgate/baseline.py     baseline mode: hashed fingerprints (path, rule, whitespace-free line, occurrence), filter_new
vetgate/thresholds.py   default thresholds (single source of truth for packs, repo.py, config.py and the docs)
vetgate/config.py       .vetgate.toml loader (repo root; --config FILE / --no-config): focus, min_severity, disable, exclude, include_tests, [thresholds], [severity]; CLI flags win
vetgate/repo.py         repo-level helper checks: DUPLICATE_HELPER, HELPER_GRAB_BAG, UNUSED_HELPER, REINVENTED_STDLIB
vetgate/deps/           manifests.py (NuGet/npm/Composer/PyPI parsers), osv.py (OSV client + cache), __init__.py
                        (DEPENDENCY_VULNERABLE, focus deps, opt-in network; DEPENDENCY_UNPINNED, security, offline)
vetgate/web.py          MASS_ASSIGNMENT_ROLE, UNSAFE_FILE_UPLOAD, WEBSHELL_PATTERN + 4 low heuristics
                        (IDOR, admin, rate limit, export) on the same units; docs/rules/web.md
vetgate/payments.py     CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED, COUPON_REUSE_RACE engine on per-function units;
                        each pack's payments.py builds the units (endpoints, request roots); docs/rules/payments.md
vetgate/money.py        money / paid-resource heuristics (low, focus practices): MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY,
                        PAID_CALL_UNCAPPED, PAID_CALL_NO_CACHE, BALANCE_LOST_UPDATE, CLIENT_DISCOUNT_UNBOUNDED
vetgate/money_ast.py    money.py on the pack's tree-sitter tree (6.20 v1): function bodies, member calls, numeric
                        literals; regex path kept as fallback (no tree / parse errors / bad UTF-8)
vetgate/markup.py       IMG_NO_ALT, CLICK_NO_KEYBOARD, SCRIPT_NO_SRI (html pack, .jsx/.tsx and Razor); perf_analyze:
                        RENDER_BLOCKING_SCRIPT, IMG_NOT_LAZY (html incl. .ejs, Razor, Blade; focus performance)
vetgate/languages/{csharp,nodejs,php}/qp.py  request-path quality / performance rules (low): SHARED_MUTABLE_STATE,
                        CANCELLATION_NOT_FORWARDED, REQUEST_BODY_UNVALIDATED, ENV_READ_OUTSIDE_CONFIG, PLACEHOLDER_CHECK,
                        CLIENT_PER_REQUEST, STREAM_PIPE_CRASH, CALLBACK_CRASHES_PROCESS, RESPONSE_WITHOUT_RETURN,
                        LOOSE_EQUALITY, UNBOUNDED_QUERY, UNBOUNDED_CACHE, SEQUENTIAL_AWAITS, SYNC_HASH_IN_HANDLER,
                        BLOCKING_CALL_IN_HANDLER, STATIC_ASSETS_NO_CACHE; see each module docstring and NOTES-r3-qp.md
vetgate/agentic.py      agent shortcuts: AUTH_BYPASS_PATTERN, BROAD_CATCH_SILENT_RETURN, NOT_IMPLEMENTED_STUB,
                        GATE_BYPASS, TEST_WEAKENED (escalate: shown once by the hook when just added); docs/rules/agentic.md
hooks/post_edit_gate.py repo-checkout wrapper for the PostToolUse hook
vetgate/pre_commit.py   `vetgate-pre-commit`: git pre-commit gate on staged files: blocks medium+, lists low
                        (skip once: --no-verify); VETGATE_NO_NETWORK=1 forced. `.pre-commit-hooks.yaml` = framework hook
hooks/pre_commit.py     backward-compatible wrapper for repos that call the raw path
vetgate/feedback.py     local case log (~/.vetgate/findings.jsonl), resolve (fixed/suppressed; the hook appends
                        resolution events), `vetgate stats`, dataset export, issue report
vetgate/languages/__init__.py   registry: LANGUAGE_PACKAGES, for_path() (extension + optional accepts())
vetgate/languages/csharp/       common.py (parser, TaintAnalyzer, helpers), security.py, security_web.py, security_extra.py,
                                debug.py, quality.py, practices.py, practices_more.py,
                                cost.py (PAID_API_UNBOUNDED, SELF_RECURSION), parity.py (CODE_INJECTION, NOSQL_INJ,
                                SYNC_IO_IN_HANDLER)
vetgate/languages/razor/        .cshtml/.razor: XSS_RAW_HTML + markup rules
vetgate/languages/actions/      .github/workflows/*.yml: GHA_SCRIPT_INJECTION, GHA_PR_TARGET_CHECKOUT, GHA_PERMISSIONS_BROAD,
                                GHA_ACTION_UNPINNED, GATE_BYPASS (continue-on-error); line-based, docs/rules/actions.md
vetgate/llm.py                  LLM_OUTPUT_TO_SINK engine (called from agentic.py)
vetgate/redos.py                REDOS regex analyser shared by the C#, Node and PHP packs (own parser, no deps, capped)
vetgate/languages/nodejs/imports.py  IMPORT_NOT_DECLARED (package.json chain + workspaces + tsconfig aliases)
vetgate/languages/config/       language-agnostic config pack (MATCH_BY_NAME): appsettings*.json, *.config, .env*, compose,
                                Dockerfile, application*.yml/.properties, config/*.json: CONFIG_HARDCODED_SECRET;
                                docker.py: DOCKER_* rules
vetgate/envfiles.py             ENV_FILE_NOT_GITIGNORED / ENV_GITIGNORE_GAP (security; CLI full scan, --diff = changed files)
vetgate/gitignore.py            git_state() / dir_ignored(): git ls-files / check-ignore, fallback .gitignore parser
vetgate/gitsafe.py              every git call: hardened against hostile .git/config (fsmonitor, filters, ext diff, submodules)
vetgate/languages/nodejs/       common.py (parsers, TaintAnalyzer), security.py, cost.py (PAID_API_UNBOUNDED),
                                practices.py (incl. SELF_RECURSION), extra.py (baseline parity rules)
vetgate/languages/php/          .php/.phtml: common.py (parser, TaintAnalyzer), security.py (baseline + Blade {!! !!}),
                                cost.py (PAID_API_UNBOUNDED), practices.py (debug/quality)
vetgate/languages/html/         .html/.htm/.vue/.svelte -> vetgate/markup.py
fixtures/<lang>/*_fixture.*     regression fixtures (FIXTURE-RULES header + EXPECT markers)
tests/test_fixtures.py          fixtures, core, feedback/redaction
tests/test_repo.py              repo-level helper rules
tests/test_config.py            .vetgate.toml parsing, CLI precedence, exclude, thresholds (example toml == defaults)
tests/test_pre_commit.py        pre-commit entry point, legacy wrapper, hook manifest
docs/vetgate.example.toml       commented example config
run_fixtures.py                 fixtures + false-positive targets (from --fp-target, $VETGATE_FP_TARGETS, vetgate.local.json)
docs/rules/csharp.md, nodejs.md, php.md rule references
docs/rules/baseline.md          rules every language pack must implement
SKILL.md                        agent skill: when to run the gate and how to act on findings
```

## Language pack contract

A pack in `vetgate/languages/<name>/__init__.py` exposes `NAME`, `EXTENSIONS`, `FOCUSES` (focus -> module id),
`is_test_file(path)`, an optional `accepts(path)`, and `analyze(path, source, focuses, options) ->
(findings, syntax_errors)`. Findings are built with `vetgate.core.make_finding` and must fill all four
why-fields. Register the pack in `LANGUAGE_PACKAGES`.

## Taint model (C#)

- Sources: `[From*]` string parameters, string parameters of `[Http*]` actions and of `app.Map*` lambdas,
  `Request.Query/Form/Headers/RouteValues/Cookies/Body`.
- Propagation: local assignments; well-known string/path builders only (`STRING_BUILDERS`: Format, Concat,
  Combine, Append...). Your own helpers propagate only through same-file *return summaries*. Call-site
  seeding taints a helper's parameters when a caller passes request data.
- Killed by numeric/Guid parsing, `Path.GetFileName`, encoders, methods named sanitize/validate/escape...,
  comparisons, and switch expressions with literal arms.
- "Leading" mode (SSRF, OPEN_REDIRECT): flagged only when request data controls the start (scheme/host).
- SQL also has `_SqlFlowTracer`: SQL text built in one helper and executed raw in another (max 4 hops).

## Commands

```
vetgate <paths> [--focus security,debug,quality,practices,performance,all] [--format json|text|compact|sarif]
vetgate <repo> --diff [REF]          only changed files
vetgate <repo> --focus quality       includes the repo-level helper checks (full scans only)
vetgate <repo> --write-baseline [FILE]   record current findings; later runs auto-hide them (--baseline FILE, --no-baseline)
vetgate feedback [--export cases.jsonl]
vetgate report FILE:LINE [--kind false-positive|missed-issue] [--open]
python -m pytest -q   (or python -m unittest discover -s tests)
python run_fixtures.py               FP targets from --fp-target, $VETGATE_FP_TARGETS (os.pathsep list) or the
                                     gitignored vetgate.local.json {"fp_targets": [...]}; none = FP step skipped
```

Use a local virtualenv with `pip install -e .` (plus pytest).

## Release process

1. Bump `version` in `pyproject.toml` and `vetgate/__init__.py`, and add a `CHANGELOG.md` entry.
2. Run `python -m unittest discover -s tests` and `python run_fixtures.py` (all green, 0 medium+ on targets).
3. Commit, push, then `git tag -a vX.Y.Z` and push the tag. `publish.yml` publishes to PyPI with Trusted
   Publishing (no token, action pinned by SHA).
4. Only release when the user explicitly asks.
5. GitHub push protection blocks provider-format secrets, so fixtures must use fake values that do not match
   real token formats.

## Calibration targets

- A private ~2,800-file .NET codebase (path in `vetgate.local.json`, never committed): 0 medium+.
- Public repos used for false-positive triage: dotnet/eShop, nopSolutions/nopCommerce, bitwarden/server,
  jellyfin/jellyfin. The remaining medium+ hits there were reviewed and are true positives (e.g. stack trace
  returned in a Bitwarden SSO endpoint, tokens logged in eShop webhooks).
- Node: TryGhost/Ghost, payload, vercel/commerce (0 medium+), juice-shop (intentional vulns found), cal.com
  (remaining hits reviewed: Math.random API keys, rejectUnauthorized:false, logged tokens).
- PHP: monicahq/monica (0 medium+), WordPress (5 reviewed medium+, see docs/rules/php.md), DVWA (vulns found).
- Thresholds (`vetgate/thresholds.py`): OVERLONG_METHOD 80 lines (line count only; own body, nested functions and
  JSX components excluded), DEEP_NESTING 4 levels, HIGH_COMPLEXITY 15, OVERLONG_FILE 500 lines,
  DUPLICATE_HELPER >= 8 lines and 60 tokens, HELPER_GRAB_BAG > 15 functions.
- Vendored code (`core.is_vendored`: `wwwroot/lib`, `wwwroot/lib_npm`, `lib/packages`, `vendor`, `third_party`,
  `thirdparty`, `*.min.js`, `*.bundle.js`) is skipped below a scanned directory and in `--diff` lists, never for an
  explicit file; kept out of `IGNORED_DIRS` (the hook and the deps / env walkers use that set).
- Scans skip `.claude`, `.worktrees`, `worktrees` only below the scanned directory (agent copies of the repo).
  A directory below the target is skipped as a git worktree only when its own `.git` file points to an existing
  `<repo>/.git/worktrees/<name>` (or a bare repo's `worktrees/<name>`) (submodules / stale gitdirs are scanned; a folder holding worktrees is walked,
  each worktree child skipped). Named `*-wt` / `wt-*` (or directly inside one): always; any other name: only
  inside its own main repo. `bin_*` / `publish` only when git ignores them; every skipped copy is listed in
  `skipped_dirs` (JSON) or one stderr line.

## Current state (0.5.x)

- C# security: SQL_INJ, CMD_INJ, CODE_INJECTION, NOSQL_INJ, PATH_TRAVERSAL, INSECURE_DESERIALIZATION,
  HARDCODED_SECRET, WEAK_CRYPTO, SSRF, OPEN_REDIRECT, XSS_RAW_HTML, XXE, CERT_VALIDATION_DISABLED,
  JWT_VALIDATION_DISABLED, JWT_HTTPS_METADATA_DISABLED, INSECURE_RANDOM, CORS_PERMISSIVE, LDAP_INJ, XPATH_INJ,
  REGEX_INJECTION, INSECURE_COOKIE, LOG_SENSITIVE_DATA, EXCEPTION_DETAILS_IN_RESPONSE, PAID_API_UNBOUNDED,
  ENDPOINT_NO_AUTH (low). Plus practices, quality (incl. SELF_RECURSION, OVERLONG_FILE) and debug.
- Node.js security: the same baseline plus PROTOTYPE_POLLUTION; practices: console output, sync I/O in
  handlers, promises without catch, process.exit, new Buffer, async executors, ASYNC_NO_TRY_CATCH.
- Markup (HTML/Vue/Svelte/JSX/TSX/Razor): IMG_NO_ALT, CLICK_NO_KEYBOARD, SCRIPT_NO_SRI.
- Repo-level: DUPLICATE_HELPER, HELPER_GRAB_BAG, UNUSED_HELPER, REINVENTED_STDLIB.
- Hooks: PostToolUse (per edit) and git pre-commit (staged files; `vetgate-pre-commit`, the pre-commit framework
  hook, or the legacy `hooks/pre_commit.py` path that existing repos call from `.git/hooks/pre-commit`).
- Feedback loop: local case log, fixed/suppressed labels, dataset export, reviewed GitHub reports.

## Next steps

1. PHP pack gaps: ASYNC_NO_TRY_CATCH, FIRE_AND_FORGET, SYNC_IO_IN_HANDLER (see docs/rules/php.md).
2. Known trade-offs flagged by security review (kept for low noise, revisit with data): files with lines over
   3000 chars are skipped as minified; guard names are function-wide, not dominance-checked; the path
   traversal resolve+startsWith check is function-wide.
3. Later: a ready-to-use GitHub Action (SARIF in PRs), a per-repo `.vetgate.toml`, and a learned second layer trained on exported cases once there are a few hundred.
