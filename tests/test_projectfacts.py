import pytest

from vetgate import projectfacts as pf


@pytest.mark.parametrize("name,suffix,ok", [
    ("package.json", ".json", True),
    ("appsettings.Production.json", ".json", True),
    ("staticwebapp.config.json", ".json", True),
    ("vercel.json", ".json", True),
    ("package-lock.json", ".json", False),
    ("pnpm-lock.yaml", ".yaml", False),
    ("common.json", ".json", False),
    ("OpenApi.json", ".json", False),
    ("ci.yml", ".yml", True),
    ("Startup.cs", ".cs", True),
])
def test_worth_reading(name, suffix, ok):
    assert pf._worth_reading(name, suffix) is ok


def _walk(tmp_path):
    return pf._walk(tmp_path)


def test_walk_finds_a_control_in_config_and_code(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"helmet": "^7"}}')
    (tmp_path / "app.js").write_text("app.use(csurf())")
    facts = _walk(tmp_path)
    assert facts["headers_xfo"] and facts["js_csrf"] and not facts["js_samesite"]


def test_walk_ignores_lockfiles_and_translations(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"helmet": 1}')
    (tmp_path / "locales").mkdir()
    (tmp_path / "locales" / "en.json").write_text('{"csrf": "token"}')
    (tmp_path / "lang").mkdir()
    (tmp_path / "lang" / "es.yml").write_text("csrf: token")
    facts = _walk(tmp_path)
    assert not any(facts.values())


# ------------------------------------------------------------------ ASYNC_NO_TRY_CATCH: framework error handling

ROUTE_JS = ('const express = require("express");\nconst router = express.Router();\n'
            'router.post("/x", async (req, res) => {\n  res.json(await db.save(req.body));\n});\n')
ACTION_CS = ('using Microsoft.AspNetCore.Mvc;\n[ApiController]\npublic class OrdersController : ControllerBase\n{\n'
             '    [HttpPost("{id:guid}/ship")]\n    public async Task<IActionResult> Ship(Guid id)\n    {\n'
             '        return Ok(await _svc.ShipAsync(id));\n    }\n}\n')


@pytest.fixture
def git_project(tmp_path):
    pf._cache.clear()
    pf.set_scope({})
    (tmp_path / ".git").mkdir()
    yield tmp_path
    pf._cache.clear()
    pf.set_scope({})


def _async_hits(path):
    from vetgate import languages
    lang = languages.get("csharp" if path.suffix == ".cs" else "nodejs")
    pf._cache.clear()
    findings, _ = lang.analyze(path, path.read_bytes(), ["quality"], {})
    return [f for f in findings if f["rule"] == "ASYNC_NO_TRY_CATCH"]


@pytest.mark.parametrize("pkg,quiet", [('{"dependencies": {"express": "^5.1.0"}}', True),
                                       ('{"dependencies": {"express": "5.x"}}', True),
                                       ('{"dependencies": {"express": "^4.18.2"}}', False)])
def test_express_version_in_package_json(git_project, pkg, quiet):
    (git_project / "package.json").write_text(pkg)
    route = git_project / "src" / "routes" / "orders.js"
    route.parent.mkdir(parents=True)
    route.write_text(ROUTE_JS)
    assert pf.proves_fact(route, "js_async_errors") is quiet
    assert (not _async_hits(route)) is quiet


def test_express_version_unknown_is_quiet(git_project):
    """No package.json pins Express 4: Express 5 (npm default) forwards rejections, so the version is unknown (r1-err)."""
    route = git_project / "routes.js"
    route.write_text(ROUTE_JS)
    assert not _async_hits(route)
    (git_project / "package.json").write_text('{"dependencies": {"cors": "^2.8.5"}}')
    assert not _async_hits(route)
    (git_project / "package.json").write_text('{"dependencies": {"express": "~4.21.0"}}')
    assert _async_hits(route)


def test_express_async_errors_in_another_file(git_project):
    (git_project / "package.json").write_text('{"dependencies": {"express": "^4.18.2"}}')
    route = git_project / "routes.js"
    route.write_text(ROUTE_JS)
    assert _async_hits(route)
    (git_project / "app.js").write_text('require("express-async-errors");\n')
    assert not _async_hits(route)


def test_cs_global_exception_handler_quiets_actions_only(git_project):
    ctl = git_project / "Controllers" / "OrdersController.cs"
    ctl.parent.mkdir()
    ctl.write_text(ACTION_CS)
    assert not _async_hits(ctl)  # no host in the tree (a slice / class library): the handler lives elsewhere (r1-err)
    (git_project / "Program.cs").write_text('var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n'
                                            'app.MapControllers();\napp.Run();\n')
    assert len(_async_hits(ctl)) == 1  # host visible, no handler; the "{" of the route template does not hide the action
    (git_project / "Program.cs").write_text('var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n'
                                            'app.UseExceptionHandler("/error");\n')
    assert not _async_hits(ctl)
    worker = git_project / "Worker.cs"
    worker.write_text("public class Worker : BackgroundService\n{\n"
                      "    protected override async Task ExecuteAsync(CancellationToken ct)\n    {\n"
                      "        await Task.Delay(1000, ct);\n    }\n}\n")
    assert len(_async_hits(worker)) == 1  # the HTTP exception handler does not cover a hosted service


def test_proves_fact_is_false_without_git_or_walk(tmp_path):
    pf._cache.clear()
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^5.0.0"}}')
    route = tmp_path / "routes.js"
    route.write_text(ROUTE_JS)
    pf.set_scope({})
    assert pf.proves_fact(route, "js_async_errors") is False  # no .git: never walk, keep reporting
    (tmp_path / ".git").mkdir()
    assert pf.proves_fact(route, "js_async_errors") is True
    pf._cache.clear()
    pf.set_scope({"scope": "diff"})
    try:
        assert pf.proves_fact(route, "js_async_errors") is False  # hook / --diff: no walk, keep reporting
    finally:
        pf.set_scope({})
        pf._cache.clear()
