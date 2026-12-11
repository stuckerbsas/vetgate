"""r2-err: cross-file error-handling rules (imported async callees, error middleware in its own module) and the
Laravel config/app.php debug flag, which need real file paths."""
from vetgate.languages import nodejs, php


def _node(path):
    findings, _ = nodejs.analyze(path, path.read_bytes(), list(nodejs.FOCUSES), {})
    return {(f["rule"], f["line"]) for f in findings}


def _php(path):
    findings, _ = php.analyze(path, path.read_bytes(), list(php.FOCUSES), {})
    return {(f["rule"], f["line"]) for f in findings}


def test_floating_promise_on_imported_async_callee(tmp_path):
    (tmp_path / "mailer.js").write_text(
        "async function sendReceipt(o) { if (!o.email) throw new Error('x'); return true; }\n"
        "async function safeSend(o) { try { await sendReceipt(o); } catch (e) { log(e); } }\n"
        "function syncThing() { return 1; }\n"
        "module.exports = { sendReceipt, safeSend, syncThing };\n")
    route = tmp_path / "route.js"
    route.write_text(
        "const { sendReceipt, safeSend, syncThing } = require('./mailer');\n"
        "async function handler(req, res) {\n"
        "  sendReceipt(req.body);\n"
        "  safeSend(req.body);\n"
        "  syncThing();\n"
        "  await sendReceipt(req.body);\n"
        "  res.end();\n"
        "}\n"
        "module.exports = handler;\n")
    got = {line for rule, line in _node(route) if rule == "FLOATING_PROMISE"}
    assert got == {3}


def test_floating_promise_esm_import(tmp_path):
    (tmp_path / "jobs.ts").write_text("export async function enqueue(x: string) { await db.insert(x); }\n")
    f = tmp_path / "svc.ts"
    f.write_text("import { enqueue } from './jobs';\nexport async function run() {\n  enqueue('a');\n}\n")
    assert ("FLOATING_PROMISE", 3) in _node(f)


def test_exported_three_arg_error_handler(tmp_path):
    f = tmp_path / "errorHandler.js"
    f.write_text("function errorHandler(err, req, res) {\n  res.status(500).json({ error: 'x' });\n}\n"
                 "module.exports = errorHandler;\n")
    assert ("ERROR_MIDDLEWARE_ARITY", 1) in _node(f)


def test_three_arg_helper_called_directly_is_quiet(tmp_path):
    f = tmp_path / "errors.js"
    f.write_text("function errorHandler(err, req, res) { res.status(500).end(); }\n"
                 "function wrap(fn) { return (req, res) => fn(req, res).catch(e => errorHandler(e, req, res)); }\n"
                 "module.exports = { errorHandler, wrap };\n")
    assert not {r for r, _ in _node(f)} & {"ERROR_MIDDLEWARE_ARITY"}


def test_imported_error_handler_before_routes(tmp_path):
    (tmp_path / "errorHandler.js").write_text(
        "module.exports = function (err, req, res, next) { res.status(500).end(); };\n")
    app = tmp_path / "app.js"
    app.write_text("const express = require('express');\nconst errorHandler = require('./errorHandler');\n"
                   "const orders = require('./orders');\nconst app = express();\n"
                   "app.use(errorHandler);\napp.use('/api/orders', orders);\nmodule.exports = app;\n")
    assert ("ERROR_MIDDLEWARE_BEFORE_ROUTES", 5) in _node(app)
    app.write_text("const express = require('express');\nconst errorHandler = require('./errorHandler');\n"
                   "const orders = require('./orders');\nconst app = express();\n"
                   "app.use('/api/orders', orders);\napp.use(errorHandler);\nmodule.exports = app;\n")
    assert not {r for r, _ in _node(app)} & {"ERROR_MIDDLEWARE_BEFORE_ROUTES"}


def test_import_of_non_js_file_does_not_crash(tmp_path):
    (tmp_path / "data.json").write_text('{"a": 1}')
    f = tmp_path / "app.js"
    f.write_text("const data = require('./data.json');\nconst app = require('express')();\napp.use(data);\n")
    _node(f)


def test_laravel_debug_literal(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    f = cfg / "app.php"
    f.write_text("<?php\nreturn [\n    'name' => 'x',\n    'debug' => true,\n];\n")
    assert ("DEBUG_ERROR_DETAILS_ENABLED", 4) in _php(f)
    f.write_text("<?php\nreturn [\n    'debug' => (bool) env('APP_DEBUG', false),\n    'x' => ['debug' => true],\n];\n")
    assert not {r for r, _ in _php(f)} & {"DEBUG_ERROR_DETAILS_ENABLED"}


def test_debug_key_outside_laravel_config_is_quiet(tmp_path):
    f = tmp_path / "settings.php"
    f.write_text("<?php\nreturn ['debug' => true];\n")
    assert not {r for r, _ in _php(f)} & {"DEBUG_ERROR_DETAILS_ENABLED"}


def test_error_callback_ignored_quiet_in_tests(tmp_path):
    src = "fs.readFile(p, (err, data) => {\n  use(data);\n});\n"
    app = tmp_path / "app.js"
    app.write_text(src)
    assert ("ERROR_CALLBACK_IGNORED", 1) in _node(app)
    t = tmp_path / "test"
    t.mkdir()
    spec = t / "app.test.js"
    spec.write_text(src)
    assert not {r for r, _ in _node(spec)} & {"ERROR_CALLBACK_IGNORED"}
