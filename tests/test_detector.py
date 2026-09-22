from src.detector import (
    calculate_request_frequency,
    calculate_risk,
    detect_request_burst,
)


def test_request_frequency():
    entries = [
        {
            "ip": "192.168.1.10",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/index.html",
            "status": 200,
        },
        {
            "ip": "192.168.1.10",
            "timestamp": "22/Sep/2026:10:00:02",
            "method": "GET",
            "path": "/about.html",
            "status": 200,
        },
    ]

    frequency = calculate_request_frequency(entries)

    assert frequency == 2.0


def test_low_risk():
    entries = [
        {
            "ip": "192.168.1.10",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/index.html",
            "status": 200,
        },
        {
            "ip": "192.168.1.10",
            "timestamp": "22/Sep/2026:10:00:05",
            "method": "GET",
            "path": "/about.html",
            "status": 200,
        },
    ]

    result = calculate_risk(entries)

    assert result["risk_level"] == "LOW"
    assert result["risk_score"] == 1
    assert "High path diversity" in result["indicators"]


def test_high_risk():
    entries = [
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:01",
            "method": "GET",
            "path": "/admin.php",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:02",
            "method": "GET",
            "path": "/backup.zip",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:03",
            "method": "GET",
            "path": "/config.php",
            "status": 403,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:04",
            "method": "GET",
            "path": "/database.sql",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:05",
            "method": "GET",
            "path": "/admin/login.php",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:06",
            "method": "GET",
            "path": "/wp-admin",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:07",
            "method": "GET",
            "path": "/phpmyadmin",
            "status": 403,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:08",
            "method": "GET",
            "path": "/test.php",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:09",
            "method": "GET",
            "path": "/old-site",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:01:10",
            "method": "GET",
            "path": "/secret",
            "status": 404,
        },
    ]

    result = calculate_risk(entries)

    assert result["risk_level"] == "HIGH"
    assert result["risk_score"] == 13
    assert "Suspicious paths detected" in result["indicators"]
    assert "High path diversity" in result["indicators"]
    assert "Short-time request burst detected" in result["indicators"]


def test_custom_request_threshold():
    entries = [
        {
            "ip": "192.168.1.50",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/page1",
            "status": 200,
        },
        {
            "ip": "192.168.1.50",
            "timestamp": "22/Sep/2026:10:00:02",
            "method": "GET",
            "path": "/page2",
            "status": 200,
        },
    ]

    result = calculate_risk(entries)

    assert result["risk_score"] == 3
    assert "High request frequency" in result["indicators"]
    assert "High path diversity" in result["indicators"]


def test_high_path_diversity():
    entries = [
        {
            "ip": "192.168.1.60",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/admin",
            "status": 404,
        },
        {
            "ip": "192.168.1.60",
            "timestamp": "22/Sep/2026:10:00:02",
            "method": "GET",
            "path": "/login",
            "status": 404,
        },
        {
            "ip": "192.168.1.60",
            "timestamp": "22/Sep/2026:10:00:03",
            "method": "GET",
            "path": "/backup",
            "status": 404,
        },
        {
            "ip": "192.168.1.60",
            "timestamp": "22/Sep/2026:10:00:04",
            "method": "GET",
            "path": "/config",
            "status": 404,
        },
        {
            "ip": "192.168.1.60",
            "timestamp": "22/Sep/2026:10:00:05",
            "method": "GET",
            "path": "/private",
            "status": 404,
        },
    ]

    result = calculate_risk(entries)

    assert "High path diversity" in result["indicators"]


def test_request_burst_detected():
    entries = [
        {
            "ip": "192.168.1.70",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/page1",
            "status": 404,
        },
        {
            "ip": "192.168.1.70",
            "timestamp": "22/Sep/2026:10:00:02",
            "method": "GET",
            "path": "/page2",
            "status": 404,
        },
        {
            "ip": "192.168.1.70",
            "timestamp": "22/Sep/2026:10:00:03",
            "method": "GET",
            "path": "/page3",
            "status": 404,
        },
        {
            "ip": "192.168.1.70",
            "timestamp": "22/Sep/2026:10:00:04",
            "method": "GET",
            "path": "/page4",
            "status": 404,
        },
        {
            "ip": "192.168.1.70",
            "timestamp": "22/Sep/2026:10:00:05",
            "method": "GET",
            "path": "/page5",
            "status": 404,
        },
    ]

    assert detect_request_burst(entries) is True


def test_request_burst_not_detected():
    entries = [
        {
            "ip": "192.168.1.80",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/page1",
            "status": 200,
        },
        {
            "ip": "192.168.1.80",
            "timestamp": "22/Sep/2026:10:00:10",
            "method": "GET",
            "path": "/page2",
            "status": 200,
        },
        {
            "ip": "192.168.1.80",
            "timestamp": "22/Sep/2026:00:00:20",
            "method": "GET",
            "path": "/page3",
            "status": 200,
        },
        {
            "ip": "192.168.1.80",
            "timestamp": "22/Sep/2026:00:00:30",
            "method": "GET",
            "path": "/page4",
            "status": 200,
        },
        {
            "ip": "192.168.1.80",
            "timestamp": "22/Sep/2026:00:00:40",
            "method": "GET",
            "path": "/page5",
            "status": 200,
        },
    ]

    assert detect_request_burst(entries) is False