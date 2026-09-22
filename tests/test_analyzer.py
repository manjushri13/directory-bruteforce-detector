from src.analyzer import analyze_log_file


def test_analyze_sample_log():
    result = analyze_log_file("logs/sample_access.log")

    assert result["total_requests"] == 13
    assert result["risk_level"] == "HIGH"
    assert result["risk_score"] >= 6
    assert len(result["indicators"]) >= 3