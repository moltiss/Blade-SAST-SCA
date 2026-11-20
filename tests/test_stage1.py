import json
from sastsca.cli import main


def run(tmp_path, capsys, *extra):
    status = main(["scan", "--path", str(tmp_path), "--config", str(tmp_path / "not-present.yml"), *extra])
    return status, json.loads(capsys.readouterr().out)


def test_gitignore_nested_and_defaults(tmp_path, capsys):
    (tmp_path / ".gitignore").write_text("ignored.py\n", encoding="utf-8")
    (tmp_path / "ignored.py").write_text("eval(user_input)")
    (tmp_path / "ok.py").write_text("print(1)")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / ".gitignore").write_text("*.py\n!keep.py\n")
    (sub / "keep.py").write_text("print(2)")
    (sub / "skip.py").write_text("eval(data)")
    code, report = run(tmp_path, capsys)
    assert code == 0 and report["source_files"] == 2
    assert report["findings"] == []


def test_secret_redacted(tmp_path, capsys):
    (tmp_path / "app.py").write_text('DB_PASSWORD = "demo-only-value"\n')
    code, report = run(tmp_path, capsys)
    assert code == 1 and report["findings"][0]["rule"] == "SAST-001"
    assert "demo-only-value" not in json.dumps(report)


def test_ast_real_call_not_comment_or_string(tmp_path, capsys):
    (tmp_path / "app.py").write_text('# eval(a)\ntext = "eval(a)"\nimport subprocess as sp\nsp.run(command, shell=True)\n')
    code, report = run(tmp_path, capsys)
    assert code == 1 and len(report["findings"]) == 1
    assert report["findings"][0]["line"] == 4


def test_js_and_suppression(tmp_path, capsys):
    (tmp_path / "check.js").write_text('eval(value); // sast-ignore SAST-002\nconst token = "dummy-demo-token";\n')
    code, report = run(tmp_path, capsys)
    assert code == 1 and [x["rule"] for x in report["findings"]] == ["SAST-001"]


def test_error_exit(tmp_path, capsys):
    (tmp_path / "bad.py").write_text("def invalid(")
    code, report = run(tmp_path, capsys)
    assert code == 2 and report["errors"]


def test_config_rule_toggle_and_exclusion(tmp_path, capsys):
    (tmp_path / "a.py").write_text('password = "dummy-test-password"\n')
    (tmp_path / "excluded.py").write_text('eval(data)\n')
    conf = tmp_path / "local.yml"
    conf.write_text('rules:\n  SAST-001: false\nexclude:\n  - excluded.py\n')
    code = main(["scan", "--path", str(tmp_path), "--config", str(conf)])
    assert code == 0 and not json.loads(capsys.readouterr().out)["findings"]


def test_md_and_threshold(tmp_path, capsys):
    (tmp_path / "a.py").write_text('eval(data)\n')
    code = main(["scan", "--path", str(tmp_path), "--config", str(tmp_path / "none.yml"), "--format", "md", "--fail-on", "critical"])
    assert code == 0 and "SAST-002" in capsys.readouterr().out
