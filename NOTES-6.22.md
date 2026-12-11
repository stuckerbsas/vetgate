# 6.22 cross-file tests inestables: notas

## Baseline (antes de tocar codigo, 2026-12-10, PC cargado con un LLM local)
- tests/test_crossfile.py solo, 3 corridas: 0 fallos (80 s cada una).
- Suite completa, 2 corridas seguidas (-p no:cacheprovider):
  - corrida 1: 0 fallos (1118 passed, 30 min).
  - corrida 2: 28 fallos, todos `MISSED (false negative)` en test_crossfile.py::test_directory_scan,
    casos v24..v57 (bloque contiguo: desde que falla uno, fallan todos los que siguen).
- Resultado: 1 de 2 corridas completas falla. El 2026-12-09 fue v16-v18 (mismo patron, otra ventana).

## Causa raiz (confirmada)
- crossfile.reset() no limpiaba el presupuesto de tiempo (_spent/_started/_last).
- La llave de presupuesto JS es global ("js"): reloj y gasto se acumulan entre casos y modulos de test.
- Pasados los 30 s de gracia, si el gasto supera max(3 s, 8% del tiempo) el motor rechaza trabajo cross-file
  y cae al resultado de un solo archivo: los casos v* dejan de encontrar el sink (MISSED). Bajo carga pasa antes.
- Repro determinista (sin carga): VETGATE_XFILE_GRACE=0 pytest tests/test_crossfile.py -> 16 fallos (v39..v57),
  over_budget devolvio True 179 veces (wrapper en scratchpad que cuenta los rechazos).

## Fix
- vetgate/crossfile.py: reset() tambien limpia los relojes del presupuesto (producto sigue igual; reset solo lo usan tests).
- tests/conftest.py (nuevo): fixture autouse que levanta todos los presupuestos de reloj
  (crossfile.GRACE_S, JS BUDGET_FLOOR_S y FILL_BUDGET_S, C# BUDGET_SECONDS).
  Tambien pone VETGATE_XFILE_GRACE/BUDGET altos en el env para scans en subproceso.
- Intento descartado: resetear tambien cs_xfile en cada test. Vacia el indice C# cacheado y test_sinks re-camina
  un arbol temp de hasta 30k archivos en cada test (la suite se colgo >80 min). El conftest ya no resetea nada.
- Verificacion: misma repro con GRACE=0 -> 0 fallos, 0 rechazos. Via `python -m unittest` (sin conftest) con GRACE=0 -> OK
  (lo cubre el fix de reset()).

## Resultado (despues del fix, PC cargado: llama-server activo, CPU total ~92%)
- Suite completa 3 corridas seguidas: 0 fallos en las 3 (1118 passed, 981 subtests; 7, 9 y 10 min).
- Ojo: la baseline tardo 23-30 min y estas 7-10 min: la carga fue menor que cuando fallo.
- Prueba que no depende de la carga: presupuesto en cero (GRACE=0 BUDGET=0 JS_SHARE=0):
  - pytest test_crossfile + test_crossfile_cs con conftest: 10 passed, 316 subtests, 0 fallos.
  - `python -m unittest tests.test_crossfile` sin conftest: 24 fallos (66 lineas MISSED).
- La ventana v16-v18 del 12-09 no se reprodujo; que sea la misma causa es una inferencia (mismo patron).
  Hay v16-v18 en JS, C# y PHP. El fixture tambien saca el presupuesto C#; PHP no tiene presupuesto por reloj.
- Hueco extra: FILL_BUDGET_S (1.5 s por archivo) no tiene variable de entorno; scans en subproceso lo conservan.

## Huecos
- El producto sigue teniendo presupuesto por reloj (a proposito, para repos enormes): un scan real bajo carga
  puede seguir perdiendo flujos cross-file. Eso es diseno, no test.
- La llave JS "js" sigue siendo global por proceso: un proceso largo (MCP/web) arrastra reloj entre scans
  hasta 120 s de inactividad. reset() ahora lo limpia, pero el producto no llama reset() entre scans.
- test_sinks: el primer test C# camina un arbol temp de hasta 30k archivos (~44 s). Preexistente, no tocado.
- `python -m unittest` no carga conftest: ahi solo protege el fix de reset().
