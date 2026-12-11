# 3.2 JS: menos falsas alarmas (v1)

## Baseline (antes de tocar reglas)
- Fuente: benchmark/results/vetgate-0.12.0.md (benchmark/score.py, nivel warning+).
- JS: deteccion 70% (98/141), falsas alarmas 4% (4/108).
- FAs: js-cwe022-06 PATH_TRAVERSAL, js-cwe601-07 OPEN_REDIRECT, js-cwe614-06 INSECURE_COOKIE, js-cwe918-06 SSRF.
- Re-medicion con el codigo actual (0.14.0): ver abajo.

## Objetivo
- FA JS <= 2% (<= 2/108).
- Deteccion JS >= 69% (no bajar mas de 1 punto; >= 97/141).
- Re-medicion 0.14.0 (worktree, --language javascript, jobs 2): deteccion 70% (99/141), FA 4% (4/108). Mismas 4 FAs.
- Objetivo concreto: FA <= 2/108 y deteccion >= 98/141 (>= 69.2%).

## Resultado (v1)
- Benchmark JS: deteccion 70% (99/141, sin cambios), FA 0% (0/108). Las 4 FAs -> TN, ningun TP cambio (--compare).
- Sets ciegos por area (fase1-hidden, JS): iguales a resultado-1.2 (payments 2/10 FA son otras reglas).
- run_fixtures.py --skip-fp: verde. pytest: 9 + 111 passed (nodejs, benchmark, hardening, severity_parity, web).
- FA a cualquier nivel: 6% -> 3% (la cookie theme queda como nota low).

## Cambios
- common.py: checked_paths_blocked() bloquea rutas validadas por allow-list tambien cuando el sink lee req.* directo (path/ssrf/redirect).
- common.py: _allowlist_pick acepta helper local positivo (isListed(x) ? x : '/'); rechaza helpers que devuelven !LIST.includes.
- common.py: _host_check_paths: LIST.includes(new URL(x).hostname) (directo o via helper) protege solo sinks ssrf/redirect (HOST_CHECK_KINDS).
- common.py: _exits reconoce koa ctx.throw().
- security.py: INSECURE_COOKIE baja a low (no medium) en res.cookie('<nombre literal no sesion>', ..., {secure:false}).
- Host allow-list solo en la forma no by_kind de allowlist_guard_paths (no contamina mapas de taint compartidos).
- fixtures/nodejs/helper_allowlist_guards_test_fixture.js: gemelos buenos/malos.

## Huecos
- guard_applies acepta `if (isAllowed(x)) throw` invertido (preexistente, no tocado).
- _allow_check_paths en helpers no mira la polaridad del return para guardas if (preexistente).
- Benchmark chico: 4 casos; guards pueden estar algo ajustados a esos patrones.
