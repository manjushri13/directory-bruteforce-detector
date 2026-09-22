from datetime import datetime

from config import (
    MIN_REQUESTS,
    MIN_ERROR_RESPONSES,
    MIN_UNIQUE_PATHS,
    MIN_ERROR_RATIO,
    MIN_REQUEST_FREQUENCY,
    MIN_PATH_DIVERSITY,
    MIN_BURST_REQUESTS,
    BURST_WINDOW_SECONDS,
)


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


def detect_request_burst(entries):
    """
    Detect whether many requests occurred within a short time window.

    Returns:
        bool: True if a request burst is detected.
    """

    if len(entries) < MIN_BURST_REQUESTS:
        return False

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

    if len(timestamps) < MIN_BURST_REQUESTS:
        return False

    timestamps.sort()

    for index in range(len(timestamps) - MIN_BURST_REQUESTS + 1):
        window_start = timestamps[index]
        window_end = timestamps[index + MIN_BURST_REQUESTS - 1]

        window_duration = (
            window_end - window_start
        ).total_seconds()

        if window_duration <= BURST_WINDOW_SECONDS:
            return True

    return False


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

    path_diversity = len(unique_paths) / total_requests

    request_frequency = calculate_request_frequency(entries)

    request_burst = detect_request_burst(entries)

    risk_score = 0
    indicators = []

    # Indicator 1: Request volume
    if total_requests >= MIN_REQUESTS:
        risk_score += 1
        indicators.append("High request volume")

    # Indicator 2: Error responses
    if len(error_requests) >= MIN_ERROR_RESPONSES:
        risk_score += 2
        indicators.append("Multiple 403/404 responses")

    # Indicator 3: Unique paths
    if len(unique_paths) >= MIN_UNIQUE_PATHS:
        risk_score += 1
        indicators.append("Large number of unique paths")

    # Indicator 4: Path diversity
    if path_diversity >= MIN_PATH_DIVERSITY:
        risk_score += 1
        indicators.append("High path diversity")

    # Indicator 5: Suspicious paths
    if suspicious_requests:
        risk_score += 2
        indicators.append("Suspicious paths detected")

    # Indicator 6: Error ratio
    if error_ratio >= MIN_ERROR_RATIO:
        risk_score += 2
        indicators.append("High error-response ratio")

    # Indicator 7: Request frequency
    if request_frequency >= MIN_REQUEST_FREQUENCY:
        risk_score += 2
        indicators.append("High request frequency")

    # Indicator 8: Short-time request burst
    if request_burst:
        risk_score += 2
        indicators.append("Short-time request burst detected")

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