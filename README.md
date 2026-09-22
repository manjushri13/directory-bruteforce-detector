# 🛡️ Directory Brute-Force Detector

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
- Generate security alerts and reports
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
     IP Address    URL/Path     Status Code
          │            │            │
          └────────────┼────────────┘
                       ▼
                Activity Analysis
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
 Request Volume   Error Patterns   Unique Paths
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
                              Security Alert
                                   │
                                   ▼
                            Report Generation


## 🚀 How to Run

### 1. Clone the Repository

```bash
git clone https://github.com/manjushri13/directory-bruteforce-detector.git
cd directory-bruteforce-detector