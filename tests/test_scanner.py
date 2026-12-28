from devguard.scanner import scan_project


def test_scans_project_and_finds_secret(tmp_path):
    (tmp_path / "app.py").write_text('TOKEN = "abcdefghijklmnop1234"\n', encoding="utf-8")
    result = scan_project(tmp_path)
    assert result["files_scanned"] == 1
    assert result["total_findings"] == 1
    assert result["findings"][0]["rule_id"] == "possible-api-key"


def test_reports_syntax_error(tmp_path):
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    result = scan_project(tmp_path)
    assert result["files_scanned"] == 1
    assert result["findings"][0]["rule_id"] == "python-syntax-error"


def test_ignores_virtual_environment(tmp_path):
    ignored = tmp_path / ".venv"
    ignored.mkdir()
    (ignored / "package.py").write_text("eval('1 + 1')", encoding="utf-8")
    (tmp_path / "main.py").write_text("print('ok')", encoding="utf-8")
    result = scan_project(tmp_path)
    assert result["files_scanned"] == 1
    assert result["total_findings"] == 0
