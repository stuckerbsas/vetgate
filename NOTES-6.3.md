# 6.3 v1: security T4 asks the code graph for call targets (C#)

## Meta (written 2026-12-10 BEFORE any measurement; not changed afterwards)

Language: C# (reasons below). Code under test: branch `v1-t4graph63`. Baseline code: `main` 4490b27 (same commit, clean).

1. Benchmark: `python benchmark/score.py --run-vetgate --jobs 2` (PYTHONPATH forced to the code under test).
   Detection (vulnerable cases found) equal or higher, false alarms (safe cases flagged) not higher, vs baseline.
   Caveat known before running: score.py scans each case in a temp folder with no `.vetgate/graph.db`, and none of its
   13 multi-file cases is C#/JS cross-file taint. This arm only proves the fallback path changed nothing.
2. Cross-file arm (the real test of the change): the 59 `fixtures/csharp_xfile` cases (32 vulnerable, 27 safe), directory
   scan and per-file scan, with a graph built inside each temp project (`vetgate graph build`).
   Baseline = main code with graph present (main ignores it). Result = new code with graph.
   Misses not higher, false alarms not higher. Plus a counter: how many calls the graph answered vs fallback
   (if the graph never answers, "equal" means nothing and is reported as such).
3. `python run_fixtures.py` green; targeted tests `tests/test_crossfile_cs.py`, `tests/test_graph_extension_methods.py` green.
4. Hook speed: one-file scan of a C# file in Project Kryoss (its graph.db opened read-only), median of 5 runs each,
   new code with graph on vs off (env kill switch `VETGATE_T4_GRAPH=0`). Meta: on <= off + 10%.
   (Kryoss is large, not medium: it is the worst case available; noted as a deviation.)

## Why C#
- All measured graph numbers are C# (5.7/5.9 resolver: precision 95.7%, recall 88% on blind KryossApi sets; 5.13 extension
  methods: recall 93.8%, precision 100%).
- The seam is narrow: `XFile._targets` returns `(FileSummary, FnSummary, argmap)`. JS T4 resolves to `Export` objects
  (factories, instances, module values) that the graph does not model.
- JS import resolution is already shared: `graph/adapters.py` `_js_resolver` calls `nodejs/xfile.resolve_specifier`.
5. Extra cases (informative, not a gate; written before the code): `m63/extra_cases/` 2 vulnerable + 2 safe twins with
   patterns the graph resolves and T4 may not (`var x = Helper()` return type, `using static`). Same A/B as arm 2.

## Map of the duplication (C# focus; JS/PHP briefly)

| Step | T4 (security cross-file) | Graph | Note |
|---|---|---|---|
| Type index of the project | `csharp/xfile.py` `ProjectIndex` (~110 lines, regex walk of every .cs on each scan) | `symbols` table (tree-sitter, stored, incremental) | same job, two walks |
| Receiver type of a call | `common.py` `expr_type`/`_decl_type` (~75 lines) + `xfile._entries_of` (~30) | `typed` table + `resolve.py` `typed`/`ret_of`/`pick_type` | graph also reads helper return types (5.9) |
| Static call `Foo.Bar()`, this/base, partial | `_entries_of` | `Resolver.resolve` (pick_type, member, bases) | both |
| Interface -> implementers, base members | `_find` + `idx.derived` (~25) | `implementors`/`impl_methods`/`member` | both |
| Extension methods | `_extension_targets` + `EXT_RE` (~20) | `ext_for` (5.13) | both |
| `using static` bare call | missing | `static_member` | graph only (case x02) |
| Mediator handler by request type | `_handler_targets` | missing | T4 only |
| Callers of a name (reverse review) | `ProjectIndex.callers_of` (regex) | `refs.dst` | both |
| JS import specifier -> file | `nodejs/xfile.resolve_specifier` | `adapters._js_resolver` calls the same function (+ workspaces, split tsconfig) | already shared |
| JS export following (barrels, default, CommonJS) | `_module_export`/`_follow`/`_member` (~100) | `export_of` | both; T4 also models factories/instances |
| PHP | PSR-4 composer index (`php/xfile.py`) | no resolver (name only) | T4 is ahead |

Lines: C# T4 resolution ~270 lines (xfile) + ~75 (common); graph `resolve.py` 392 lines shared by all languages.
Accuracy: the graph has blind-set numbers (C#: precision 95.7%, recall 88%; ext methods 100% / 93.8%). T4 has only
end-to-end fixtures (59 cases, all green). No head-to-head on the same calls existed; the A/B below gives the first one:
on the 156 fixture calls where the graph answered, T4's own resolver picked the same targets 156 times (0 differences).

## What was built (v1)
- `vetgate/languages/csharp/xfile.py`: `XFile._targets` first asks the graph (`_graph_targets`), else `_own_targets` (old code, unchanged).
- Graph used only when: `.vetgate/graph.db` above the file, schema == 7, opened read-only (`mode=ro`), caller AND target
  file fresh (mtime + size equal to the `files` row), every ref of that name on that line is `conf='r'` with one same
  destination, destination is a method of a class/interface/struct/record. Any doubt or error -> own resolver.
- The graph picks the CLASS (and file); T4 still picks the method (arity, body, not private), expands interface ->
  implementers (`_find`), and maps extension-method arguments (receiver = arg 0).
- Kill switch `VETGATE_T4_GRAPH=0`. Counters `GRAPH_STATS`. `VETGATE_T4_GRAPH_COMPARE=1` (measurement only) runs both.
- Test: `tests/test_crossfile_cs_graph.py` (using static found with graph; not without / kill switch / stale graph).
- Measurement scripts and raw output: `m63/`.

## Results

| Arm | Baseline (main) | Result (this branch) | Meta |
|---|---|---|---|
| 1. Benchmark, 842 cases (`--jobs 2`) | detection 73% (349/476), false alarms 2% (6/366) | same, 0 cases changed | pass (fallback path only: no graph.db in benchmark) |
| 2. 59 `csharp_xfile` cases, dir + per-file, graph built | 66/66 sinks, 0 false alarms | 66/66, 0 false alarms; graph answered 156 calls, fallback 711; 156/156 agree with T4's own answer | pass |
| 3. run_fixtures + targeted tests | green | `run_fixtures.py` all green; test_crossfile_cs 6 + 120 subtests, test_graph_extension_methods, test_crossfile_cs_graph (3 new) pass | pass |
| 4. Kryoss one-file scan (`AdcsWriteEndpoints.cs`), median of 5, alternated | off 22.0 s | on 18.9 s (same code, kill switch off vs on; noise; graph answered 0 calls there: only the db open was timed) | pass, weak evidence |
| 5. Extra cases (informative) | 2/4 sinks (x02 `using static` missed), 0 false alarms | 4/4, 0 false alarms | gain on 1 pattern |

Hook: the agent hook runs with `scope=diff`, which turns T4 C# off (`projectfacts.walk_allowed()` is False). So the hook
never reaches this code: not slower by construction. Arm 4 is the closest place where T4 runs (CLI one-file scan).

## Gaps / honest notes
- Benchmark has no C#/JS cross-file case and no graph.db: it only shows "nothing broke".
- Only one real gain shown (`using static`), and on a case written by me. On the 59 existing fixtures graph and T4 agree
  100%: so far the graph adds coverage, not accuracy.
- Duplication is NOT removed yet: T4 still builds its own `ProjectIndex` walk (needed for fallback, `_find`, mediator,
  extension files). Removing it needs: graph always present (built by `vetgate init` / hook) and the mediator + review
  `callers_of` steps moved onto the graph.
- Real code: scan of `KryossApi/src/KryossApi.Web/Endpoints` with `VETGATE_T4_GRAPH_COMPARE=1`: graph answered 137
  calls, fallback 1256, agree 137, differ 0 (228 s). First check outside fixtures: no accuracy change, low coverage (10%).
- Fallback hardening (after review): any graph error (locked db, I/O) -> T4's own resolver, sqlite timeout 0.2 s,
  queries under a lock. Tests: `test_graph_error_falls_back`, `test_hook_scope_never_reaches_the_graph`
  (verified non-vacuous: with the walk on, the same call moves the counters). Arm 2 + extras re-run after the fix: same.
- CLI scans are single-threaded (no --jobs in cli.py), so the shared connection is only a long-lived-process concern.
- Long-lived process risk: `fresh_id` is cached with no TTL and the open read-only handle keeps graph.db open on
  Windows until `reset()`. Fine for one-shot CLI.
- Next step candidates: (a) T4 C# in the hook when a fresh graph exists (cheap lookups instead of the regex walk);
  (b) `callers_of` from `refs.dst`; (c) JS: same seam is harder (Export objects), import resolution already shared.
- Not committed. Branch `v1-t4graph63`.
