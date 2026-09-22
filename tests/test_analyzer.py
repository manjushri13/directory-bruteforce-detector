from src.analyzer import analyze_log_file


def test_analyze_sample_log():
    result = analyze_log_file("logs/sample_access.log")

    assert result["total_requests"] == 13
    assert result["risk_level"] == "HIGH"

    assert "192.168.1.10" in result["ip_results"]
    assert "192.168.1.20" in result["ip_results"]

    assert result["ip_results"]["192.168.1.10"]["risk_level"] == "LOW"
    assert result["ip_results"]["192.168.1.20"]["risk_level"] == "HIGH"