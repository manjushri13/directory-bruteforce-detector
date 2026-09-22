from src.log_parser import parse_log_file
from src.detector import calculate_risk


def analyze_log_file(file_path):
    """
    Parse a log file and analyze it for suspicious activity.

    Returns:
        dict: Analysis results including request count and risk assessment.
    """

    entries = parse_log_file(file_path)

    risk_result = calculate_risk(entries)

    return {
        "total_requests": len(entries),
        "risk_score": risk_result["risk_score"],
        "risk_level": risk_result["risk_level"],
        "indicators": risk_result["indicators"],
    }