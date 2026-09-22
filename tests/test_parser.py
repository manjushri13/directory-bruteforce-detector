from src.log_parser import parse_log_line


def test_parse_log_line():
    line = (
        '192.168.1.20 - - '
        '[22/Sep/2026:10:01:01] '
        '"GET /admin.php HTTP/1.1" 404'
    )

    result = parse_log_line(line)

    assert result["ip"] == "192.168.1.20"
    assert result["timestamp"] == "22/Sep/2026:10:01:01"
    assert result["method"] == "GET"
    assert result["path"] == "/admin.php"
    assert result["status"] == 404