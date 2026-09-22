import re


LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) - - '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) HTTP/\S+" '
    r'(?P<status>\d{3})'
)


def parse_log_line(line):
    """
    Parse a single Apache/Nginx-style access log line.

    Returns:
        dict: Parsed log information, or None if the line
        does not match the expected format.
    """

    match = LOG_PATTERN.match(line)

    if not match:
        return None

    return {
        "ip": match.group("ip"),
        "timestamp": match.group("timestamp"),
        "method": match.group("method"),
        "path": match.group("path"),
        "status": int(match.group("status")),
    }


def parse_log_file(file_path):
    """
    Parse all valid entries from a log file.

    Returns:
        list: A list of dictionaries containing parsed log entries.
    """

    entries = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            entry = parse_log_line(line)

            if entry:
                entries.append(entry)

    return entries