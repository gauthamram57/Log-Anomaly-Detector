# 🟣 Log Anomaly Detector (Purple Team Security Tool)

An automated log analysis and anomaly detection tool built with Python to analyze authentication logs, detect brute-force attempts, credential stuffing patterns, and flag suspicious IP addresses for security monitoring and incident response.

## 🚀 Features

- **Automated Log Parsing**: Reads and parses standard Linux authentication log format (`auth.log`).
- **Threshold-Based Anomaly Detection**: Tracks failed login frequency per IP address against customizable security thresholds.
- **Purple Team Visibility**: Bridging Red Team attack behavior simulation with Blue Team detection analytics.
- **Incident Response Artifacts**: Exports structured anomaly flags for SIEM integration or manual security auditing.

## 📁 Repository Structure

```
Log-Anomaly-Detector/
├── detector.py          # Core anomaly detection & log parsing logic
├── sample_auth.log      # Sample authentication log dataset
├── output.txt           # Detection output log
├── LICENSE              # Open source license
└── README.md            # Documentation
```

## 🛠️ Usage

```bash
# Clone the repository
git clone https://github.com/gauthamram57/Log-Anomaly-Detector.git
cd Log-Anomaly-Detector

# Run anomaly detector
python3 detector.py
```

## 🛡️ Detection Logic

- **Red Team Perspective**: Identifies patterns matching brute-force attempts, dictionary attacks, and credential stuffing.
- **Blue Team Perspective**: Enables real-time log ingestion, threshold alerting, and IP reputation tracking.

## 📜 License

This project is licensed under the [MIT License](LICENSE).
