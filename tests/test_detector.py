from src.detector import calculate_risk, calculate_request_frequency


def test_detect_bruteforce_activity():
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
    assert result["risk_score"] >= 6
    assert len(result["indicators"]) >= 3
    assert "High request frequency" in result["indicators"]


def test_request_frequency():
    entries = [
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:00:00",
            "method": "GET",
            "path": "/test1",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:00:01",
            "method": "GET",
            "path": "/test2",
            "status": 404,
        },
        {
            "ip": "192.168.1.20",
            "timestamp": "22/Sep/2026:10:00:02",
            "method": "GET",
            "path": "/test3",
            "status": 404,
        },
    ]

    frequency = calculate_request_frequency(entries)

    assert frequency == 1.5