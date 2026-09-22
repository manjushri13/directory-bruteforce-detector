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


def calculate_risk(entries):
    """
    Analyze parsed log entries using multiple indicators.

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
        "indicators": indicators
    }