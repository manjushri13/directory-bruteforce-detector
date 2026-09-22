from src.reporter import generate_report


def test_generate_report(tmp_path):
    result = {
        "total_requests": 13,
        "risk_level": "HIGH",
        "ip_results": {
            "192.168.1.10": {
                "risk_score": 0,
                "risk_level": "LOW",
                "request_frequency": 0.33,
                "indicators": [],
            },
            "192.168.1.20": {
                "risk_score": 10,
                "risk_level": "HIGH",
                "request_frequency": 1.11,
                "indicators": [
                    "High request volume",
                    "Multiple 403/404 responses",
                    "Large number of unique paths",
                    "Suspicious paths detected",
                    "High error-response ratio",
                    "High request frequency",
                ],
            },
        },
    }

    report_file = tmp_path / "security_report.txt"

    generate_report(result, report_file)

    content = report_file.read_text(encoding="utf-8")

    assert "DIRECTORY BRUTE-FORCE DETECTOR" in content
    assert "Total Requests : 13" in content
    assert "Overall Risk   : HIGH" in content

    assert "192.168.1.10" in content
    assert "192.168.1.20" in content

    assert "Risk Level : LOW" in content
    assert "Risk Level : HIGH" in content

    assert "Request Frequency : 0.33 requests/second" in content
    assert "Request Frequency : 1.11 requests/second" in content

    assert "Suspicious paths detected" in content