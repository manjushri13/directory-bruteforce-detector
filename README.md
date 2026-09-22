# 🛡️ Directory Brute-Force Detector

[![Python Tests](https://github.com/manjushri13/directory-bruteforce-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/manjushri13/directory-bruteforce-detector/actions/workflows/tests.yml)

A Python-based defensive cybersecurity tool that analyzes web server access logs to detect potential directory and file brute-force activity using a multi-factor detection approach.

## 📌 Project Overview

Directory and file brute-force attacks involve repeatedly requesting different paths on a web server in an attempt to discover hidden directories, administrative panels, configuration files, backups, or other sensitive resources.

This project analyzes web server logs using a **multi-factor detection approach**. Instead of relying on a single indicator, it evaluates multiple characteristics of request activity, including HTTP error patterns, request volume, request frequency, unique paths, suspicious resource requests, and error-response ratios.

By combining multiple indicators, the project aims to distinguish potential brute-force activity from normal web traffic and reduce false positives.

The project is designed as a controlled cybersecurity learning project using simulated web server logs.

## 🎯 Objectives

- Analyze Apache/Nginx-style web server logs
- Extract IP addresses, timestamps, requested paths, HTTP methods, and status codes
- Identify suspicious 404 and 403 response patterns
- Detect unusually high request activity
- Analyze the number of unique paths requested by an IP address
- Identify rapid and repeated request activity
- Detect attempts to access potentially sensitive resources
- Combine multiple indicators to identify potential directory brute-force activity
- Assign a risk level based on the observed behavior
- Generate security reports
- Provide a simple interface for security monitoring

## ⚙️ How It Works

```text
                 Web Server Log
                       │
                       ▼
                  Log Parser
                       │
                       ▼
             Extract Request Information
                       │
          ┌────────────┼────────────┐
          ▼            ▼            ▼
     IP Address     URL/Path    Status Code
          │            │            │
          └────────────┼────────────┘
                       ▼
                Activity Analysis
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
  Request Volume  Error Patterns   Unique Paths
        │              │              │
        └──────────────┼──────────────┘
                       ▼
              Multi-Factor Detection
                       │
                       ▼
                 Risk Assessment
                       │
             ┌─────────┴─────────┐
             ▼                   ▼
      Normal Activity     Suspicious Activity
                                   │
                                   ▼
                            Security Report
```

## 🔍 Multi-Factor Detection

The detector evaluates several indicators instead of depending on a single condition.

### 1. Request Volume

Identifies IP addresses generating an unusually high number of requests.

### 2. HTTP Error Patterns

Analyzes repeated **403 Forbidden** and **404 Not Found** responses that may indicate attempts to discover unavailable resources.

### 3. Unique Path Analysis

Measures how many different paths are requested by an IP address. A large number of unique paths within a short period may indicate directory or file enumeration.

### 4. Suspicious Path Detection

Checks for requests targeting potentially sensitive or commonly probed resources such as:

```text
/admin
/admin.php
/wp-admin
/phpmyadmin
/config.php
/backup.zip
/database.sql
/test.php
/old-site
/secret
```

### 5. Error-Response Ratio

Calculates the proportion of requests resulting in 403 or 404 responses.

### 6. Request Frequency

Measures the number of requests per second within the observed time window.

These indicators are combined into a risk score rather than treating any single indicator as definitive evidence of an attack.

## 📊 Risk Assessment

| Risk Level | Description |
|---|---|
| LOW | No significant suspicious indicators detected |
| MEDIUM | Multiple suspicious indicators observed |
| HIGH | Strong combination of suspicious indicators observed |

The risk level represents an analytical assessment of the observed log activity and does not confirm that an attack was successful.

## 🛠️ Technologies Used

- **Python 3.12**
- **Regular Expressions**
- **Pytest**
- **Git**
- **GitHub**
- **GitHub Actions**

The project primarily uses Python's standard library. Pytest is used for automated testing.

## 📁 Project Structure

```text
directory-bruteforce-detector/
│
├── .github/
│   └── workflows/
│       └── tests.yml
│
├── logs/
│   ├── sample_access.log
│   └── .gitkeep
│
├── reports/
│   └── .gitkeep
│
├── src/
│   ├── analyzer.py
│   ├── detector.py
│   ├── log_parser.py
│   ├── main.py
│   └── reporter.py
│
├── tests/
│   ├── test_analyzer.py
│   ├── test_detector.py
│   ├── test_parser.py
│   └── test_reporter.py
│
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## 🚀 How to Run

### 1. Clone the Repository

```bash
git clone https://github.com/manjushri13/directory-bruteforce-detector.git
cd directory-bruteforce-detector
```

### 2. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 3. Run the Detector

The project includes a simulated web server access log for testing.

```bash
python -m src.main logs/sample_access.log
```

### 4. View the Generated Report

The detector automatically generates a security report at:

```text
reports/security_report.txt
```

## 💻 Example Output

```text
============================================================
       DIRECTORY BRUTE-FORCE DETECTOR
============================================================
Total Requests : 13
Overall Risk   : HIGH

IP Address Analysis:
------------------------------------------------------------

IP Address : 192.168.1.10
Risk Score : 0
Risk Level : LOW
Indicators:
  - No suspicious indicators detected.

IP Address : 192.168.1.20
Risk Score : 10
Risk Level : HIGH
Indicators:
  - High request volume
  - Multiple 403/404 responses
  - Large number of unique paths
  - Suspicious paths detected
  - High error-response ratio
  - High request frequency

============================================================
Report saved to: reports/security_report.txt
============================================================
```

## 📄 Generated Security Report

The detector generates a text-based security report containing:

- Report generation timestamp
- Total number of requests
- Overall risk level
- Per-IP risk assessment
- Risk score
- Request frequency
- Detected security indicators

Example:

```text
IP Address : 192.168.1.20
Risk Score : 10
Risk Level : HIGH
Request Frequency : 1.11 requests/second

Indicators:
- High request volume
- Multiple 403/404 responses
- Large number of unique paths
- Suspicious paths detected
- High error-response ratio
- High request frequency
```

## 🧪 Testing

The project includes automated tests using **pytest**.

The test suite covers:

- Log line parsing
- Brute-force detection logic
- Request frequency calculation
- Per-IP security analysis
- Security report generation

Run all tests using:

```bash
python -m pytest
```

Expected result:

```text
5 passed
```

## 🔄 Continuous Integration

GitHub Actions is configured to automatically run the test suite whenever changes are pushed to the `main` branch or a pull request is created.

The workflow:

1. Checks out the repository
2. Sets up Python 3.12
3. Installs project dependencies
4. Runs the complete pytest test suite

A successful test run is displayed using the **Python Tests** badge at the top of this README.

## 📈 Example Detection Scenario

A simulated IP address generates multiple requests within a short period:

```text
/admin.php       → 404
/backup.zip      → 404
/config.php      → 403
/database.sql    → 404
/wp-admin        → 404
/phpmyadmin      → 403
/test.php        → 404
```

The detector observes several characteristics simultaneously:

- High request volume
- Multiple 403/404 responses
- Many unique paths
- Suspicious resource requests
- High error-response ratio
- High request frequency

The combined indicators increase the risk score and result in a **HIGH** risk classification.

## 🔐 Ethical Considerations

This project is intended for **defensive cybersecurity education and security monitoring**.

The included access logs are simulated examples. The detector should only be used on logs from systems that you own or are authorized to monitor.

Detection results indicate potentially suspicious behavior and should be investigated further rather than being treated as definitive proof of an attack.

## 🔮 Future Improvements

Potential future improvements include:

- Support for additional web server log formats
- CSV and JSON report generation
- Configurable detection thresholds
- Real-time log monitoring
- Dashboard-based visualization
- Improved anomaly detection
- IP reputation integration
- More extensive automated testing
- Configurable suspicious-path patterns
- Alert notification support

## 📚 Learning Outcomes

This project provides practical experience with:

- Python programming
- Regular expressions
- Log analysis
- Defensive cybersecurity
- Security monitoring
- Threat detection concepts
- Risk scoring
- Automated testing
- Git and GitHub
- Continuous Integration using GitHub Actions

## 👩‍💻 Author

**Manjushri**

B.E. Computer Science and Engineering

Interested in:

- Cybersecurity
- Digital Forensics
- Security Monitoring
- Defensive Security

## ⚖️ License

This project is licensed under the **MIT License**. See the `LICENSE` file for details.