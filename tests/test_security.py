from devguard.security import scan_risky_calls, scan_secrets


def test_detects_hard_coded_api_key():
    findings = scan_secrets('API_KEY = "abcdefghijklmnop1234"')
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "possible-api-key"
    assert findings[0]["severity"] == "high"


def test_detects_eval_call():
    findings = scan_risky_calls("result = eval(user_input)")
    assert any(item["rule_id"] == "dynamic-eval" for item in findings)


def test_clean_source_has_no_findings():
    assert scan_secrets("message = 'hello world'") == []
    assert scan_risky_calls("print('hello')") == []
