import re
import json
import argparse
from collections import defaultdict

# Regex to capture timestamp, failed user, and IP address from auth log lines
LOG_PATTERN = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Failed\s+password\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})'
)

def detect_suspicious_activity(log_file, threshold=3, output_json=None):
    failed_attempts = defaultdict(int)
    failed_users = defaultdict(set)

    with open(log_file, "r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            match = LOG_PATTERN.search(line)
            if match:
                ip = match.group("ip")
                user = match.group("user")
                failed_attempts[ip] += 1
                failed_users[ip].add(user)
            elif "FAILED" in line or "Failed" in line:
                # Fallback for non-standard lines with IPs
                ip_match = re.search(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', line)
                if ip_match:
                    ip = ip_match.group(0)
                    failed_attempts[ip] += 1

    flagged = {}
    print("Suspicious IPs Detected:")
    print("-" * 40)
    for ip, count in failed_attempts.items():
        if count >= threshold:
            users_str = ", ".join(failed_users[ip]) if failed_users[ip] else "N/A"
            print(f"{ip} -> {count} failed attempts (Target Users: {users_str})")
            flagged[ip] = {
                "failed_attempts": count,
                "target_users": list(failed_users[ip])
            }

    if output_json and flagged:
        with open(output_json, "w", encoding="utf-8") as f:
            json.dump(flagged, f, indent=2)
        print(f"\n[+] Exported flagged anomalies to {output_json}")

    return flagged

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Log Anomaly & Brute-Force Detector")
    parser.add_argument("-f", "--file", default="sample_auth.log", help="Path to authentication log file")
    parser.add_argument("-t", "--threshold", type=int, default=3, help="Failure count threshold to flag IP")
    parser.add_argument("-o", "--output", help="Optional JSON output file path")
    args = parser.parse_args()

    detect_suspicious_activity(args.file, args.threshold, args.output)
