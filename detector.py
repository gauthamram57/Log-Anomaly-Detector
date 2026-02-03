from collections import defaultdict

THRESHOLD = 3  # number of failed attempts to flag an IP

def detect_suspicious_activity(log_file):
    failed_attempts = defaultdict(int)

    with open(log_file, "r") as file:
        for line in file:
            if "FAILED" in line:
                ip = line.split()[-1]
                failed_attempts[ip] += 1

    print("Suspicious IPs:")
    for ip, count in failed_attempts.items():
        if count >= THRESHOLD:
            print(f"{ip} → {count} failed attempts")

if __name__ == "__main__":
    detect_suspicious_activity("sample_auth.log")
