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

        print("\n" + "=" * 60)
        print("       DIRECTORY BRUTE-FORCE DETECTOR")
        print("=" * 60)

        print(f"Total Requests : {result['total_requests']}")
        print(f"Overall Risk   : {result['risk_level']}")

        print("\nIP Address Analysis:")
        print("-" * 60)

        for ip, ip_result in result["ip_results"].items():
            print(f"\nIP Address : {ip}")
            print(f"Risk Score : {ip_result['risk_score']}")
            print(f"Risk Level : {ip_result['risk_level']}")

            print("Indicators:")

            if ip_result["indicators"]:
                for indicator in ip_result["indicators"]:
                    print(f"  - {indicator}")
            else:
                print("  - No suspicious indicators detected.")

        os.makedirs("reports", exist_ok=True)

        report_file = "reports/security_report.txt"
        generate_report(result, report_file)

        print("\n" + "=" * 60)
        print(f"Report saved to: {report_file}")
        print("=" * 60)

    except FileNotFoundError:
        print(f"Error: Log file not found: {log_file}")


if __name__ == "__main__":
    main()