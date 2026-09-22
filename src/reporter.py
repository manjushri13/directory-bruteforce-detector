from datetime import datetime


def generate_report(result, output_file):
    """
    Generate a text-based security analysis report.
    """

    with open(output_file, "w", encoding="utf-8") as file:
        file.write("=" * 60 + "\n")
        file.write("DIRECTORY BRUTE-FORCE DETECTOR - SECURITY REPORT\n")
        file.write("=" * 60 + "\n\n")

        file.write(
            f"Report Generated: "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        )

        file.write(f"Total Requests : {result['total_requests']}\n")
        file.write(f"Overall Risk   : {result['risk_level']}\n\n")

        file.write("IP ADDRESS ANALYSIS\n")
        file.write("-" * 60 + "\n")

        for ip, ip_result in result["ip_results"].items():
            file.write(f"\nIP Address : {ip}\n")
            file.write(f"Risk Score : {ip_result['risk_score']}\n")
            file.write(f"Risk Level : {ip_result['risk_level']}\n")
            file.write(
                f"Request Frequency : "
                f"{ip_result.get('request_frequency', 0)} requests/second\n"
            )

            file.write("Indicators:\n")

            if ip_result["indicators"]:
                for indicator in ip_result["indicators"]:
                    file.write(f"- {indicator}\n")
            else:
                file.write("- No suspicious indicators detected.\n")

        file.write("\n" + "=" * 60 + "\n")
        file.write(
            "Note: Suspicious activity does not necessarily confirm "
            "a successful attack.\n"
        )
        file.write("=" * 60 + "\n")