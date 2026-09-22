from src.reporter import generate_report


def test_generate_report(tmp_path):
    result = {
        "total_requests": 13,
        "risk_level": "HIGH",
        "ip_results": {
            "192.168.1.10": {
                "risk_score": 0,
                "risk_level": "LOW",
                "indicators": [],
            },
            "192.168.1.20": {
                "risk_score": 8,
                "risk_level": "HIGH",
                "indicators": [
                    "High request volume",
                    "Multiple 403/404 responses",
                    "Suspicious paths detected",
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

    assert "Suspicious paths detected" in content