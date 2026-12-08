import pytest

from app.operations_checks import analyze_operations_config


def test_operations_checks_detect_config_indicators_without_echoing_values():
    sample = """DEBUG=true
LOG_LEVEL=DEBUG
logger.info("token=%s", token)
logger.info(request.headers)
audit_logging=false
security_alerts_enabled=false
log_retention_days=0
metrics_enabled=false
show_stacktrace=true
"""
    results = analyze_operations_config(sample)
    assert len(results) == 8
    assert {item.check_id for item in results if item.status == "fail"} == {
        "OPS-093", "OPS-094", "OPS-095", "OPS-096",
        "OPS-097", "OPS-098", "OPS-099", "OPS-100",
    }
    assert "token=" not in " ".join(item.evidence for item in results)


def test_operations_checks_pass_when_no_indicators_present():
    results = analyze_operations_config("APP_ENV=production\nLOG_LEVEL=INFO\n")
    assert len(results) == 8
    assert all(item.status == "pass" for item in results)


@pytest.mark.parametrize("content", ["", " "])
def test_operations_checks_reject_empty_content(content):
    with pytest.raises(ValueError):
        analyze_operations_config(content)


def test_operations_checks_reject_oversized_content():
    with pytest.raises(ValueError):
        analyze_operations_config("x" * 200_001)
