import os
import sys

from src.analyzer import analyze_log_file
from src.reporter import generate_report


def main():
    if len(sys.argv) != 2:
        print("Usage: python -m src.main <log_file>")
        return

    log_file = sys.argv[1]

    try:
        result = analyze_log_file(log_file)

        print("\n" + "=" * 50)
        print("   DIRECTORY BRUTE-FORCE DETECTOR")
        print("=" * 50)

        print(f"Total Requests : {result['total_requests']}")
        print(f"Risk Score     : {result['risk_score']}")
        print(f"Risk Level     : {result['risk_level']}")

        print("\nDetection Indicators:")

        if result["indicators"]:
            for indicator in result["indicators"]:
                print(f"  - {indicator}")
        else:
            print("  - No suspicious indicators detected.")

        os.makedirs("reports", exist_ok=True)

        report_file = "reports/security_report.txt"
        generate_report(result, report_file)

        print(f"\nReport saved to: {report_file}")
        print("=" * 50)

    except FileNotFoundError:
        print(f"Error: Log file not found: {log_file}")


if __name__ == "__main__":
    main()