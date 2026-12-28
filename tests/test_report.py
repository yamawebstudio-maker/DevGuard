from devguard.report import render_report, severity_counts, write_json_report


def test_severity_counts():
    result = {"findings": [{"severity": "high"}, {"severity": "medium"}, {"severity": "high"}]}
    assert severity_counts(result) == {"high": 2, "medium": 1, "low": 0}


def test_json_report_is_written(tmp_path):
    destination = tmp_path / "reports" / "scan.json"
    result = {"project": "demo", "files_scanned": 1, "files_skipped": 0, "total_findings": 0, "findings": []}
    assert write_json_report(result, destination) == destination
    assert '"project": "demo"' in destination.read_text(encoding="utf-8")


def test_render_report_mentions_limitations():
    report = render_report({"project": "demo", "files_scanned": 0, "files_skipped": 0, "total_findings": 0, "findings": []})
    assert "No findings detected." in report
    assert "heuristic" in report
