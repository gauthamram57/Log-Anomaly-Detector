# 🟣 Simple Log Anomaly Detector (Purple Team Project)

This project demonstrates a basic purple team concept by analyzing authentication logs to detect suspicious login behavior such as brute-force attempts.

## 🔍 What It Does
- Reads authentication logs
- Counts failed login attempts per IP address
- Flags IPs that exceed a defined threshold

## 🟥 Red Team View
Multiple failed logins may indicate:
- Brute-force attacks
- Credential stuffing

## 🟦 Blue Team View
- Log monitoring
- Early attack detection
- Incident investigation

## 🛠️ Tech Stack
- Python 3
- Log analysis
- Basic anomaly detection logic

## ▶️ How to Run
```bash
python detector.py
