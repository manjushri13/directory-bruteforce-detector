from datetime import datetime
import re


SUSPICIOUS_PATHS = [
    "/admin",
    "/admin.php",
    "/wp-admin",
    "/phpmyadmin",
    "/config.php",
    "/backup.zip",
    "/database.sql",
    "/test.php",
    "/old-site",
    "/secret",
]


def calculate_request_frequency(entries):
    """
    Calculate how many requests occurred within the observed time window.

    Returns:
        float: Requests per second.
    """

    if len(entries) < 2:
        return 0.0

    timestamps = []

    for entry in entries:
        try:
            timestamp = datetime.strptime(
                entry["timestamp"],
                "%d/%b/%Y:%H:%M:%S"
            )
            timestamps.append(timestamp)
        except ValueError:
            continue

    if len(timestamps) < 2:
        return 0.0

    time_window = (
        max(timestamps) - min(timestamps)
    ).total_seconds()

    if time_window <= 0:
        return float(len(entries))

    return len(entries) / time_window


def calculate_risk(entries):
    """
    Analyze parsed log entries using multiple security indicators.

    Returns:
        dict: Risk score, risk level, and detection indicators.
    """

    if not entries:
        return {
            "risk_score": 0,
            "risk_level": "LOW",
            "indicators": []
        }

    total_requests = len(entries)

    error_requests = [
        entry for entry in entries
        if entry["status"] in (403, 404)
    ]

    unique_paths = set(entry["path"] for entry in entries)

    suspicious_requests = [
        entry for entry in entries
        if any(
            suspicious in entry["path"].lower()
            for suspicious in SUSPICIOUS_PATHS
        )
    ]

    error_ratio = len(error_requests) / total_requests

    request_frequency = calculate_request_frequency(entries)

    risk_score = 0
    indicators = []

    # Indicator 1: Request volume
    if total_requests >= 10:
        risk_score += 1
        indicators.append("High request volume")

    # Indicator 2: Error responses
    if len(error_requests) >= 5:
        risk_score += 2
        indicators.append("Multiple 403/404 responses")

    # Indicator 3: Unique paths
    if len(unique_paths) >= 8:
        risk_score += 1
        indicators.append("Large number of unique paths")

    # Indicator 4: Suspicious paths
    if suspicious_requests:
        risk_score += 2
        indicators.append("Suspicious paths detected")

    # Indicator 5: Error ratio
    if error_ratio >= 0.50:
        risk_score += 2
        indicators.append("High error-response ratio")

    # Indicator 6: Request frequency
    if request_frequency >= 1.0:
        risk_score += 2
        indicators.append("High request frequency")

    # Final risk classification
    if risk_score >= 6:
        risk_level = "HIGH"
    elif risk_score >= 3:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "request_frequency": round(request_frequency, 2),
    }