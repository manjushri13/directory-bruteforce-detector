from src.reporter import generate_report


def test_generate_report(tmp_path):
    result = {
        "total_requests": 10,
        "risk_score": 8,
        "risk_level": "HIGH",
        "indicators": [
            "High request volume",
            "Multiple 403/404 responses",
            "Suspicious paths detected",
        ],
    }

    report_file = tmp_path / "security_report.txt"

    generate_report(result, report_file)

    content = report_file.read_text(encoding="utf-8")

    assert "DIRECTORY BRUTE-FORCE DETECTOR" in content
    assert "Total Requests : 10" in content
    assert "Risk Score     : 8" in content
    assert "Risk Level     : HIGH" in content
    assert "Suspicious paths detected" in content