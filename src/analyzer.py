from collections import defaultdict

from src.log_parser import parse_log_file
from src.detector import calculate_risk


def analyze_log_file(file_path):
    """
    Parse a log file and analyze activity separately for each IP address.

    Returns:
        dict: Overall analysis and per-IP risk assessments.
    """

    entries = parse_log_file(file_path)

    ip_entries = defaultdict(list)

    for entry in entries:
        ip_entries[entry["ip"]].append(entry)

    ip_results = {}

    for ip, entries_for_ip in ip_entries.items():
        ip_results[ip] = calculate_risk(entries_for_ip)

    highest_risk = "LOW"

    risk_priority = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    for result in ip_results.values():
        if risk_priority[result["risk_level"]] > risk_priority[highest_risk]:
            highest_risk = result["risk_level"]

    return {
        "total_requests": len(entries),
        "risk_level": highest_risk,
        "ip_results": dict(ip_results),
    }