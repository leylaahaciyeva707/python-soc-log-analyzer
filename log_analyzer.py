import re
from collections import Counter

def analyze_logs(file_path):
    failed_attempts = Counter()

    try:
        with open(file_path, "r") as file:
            for line in file:
                if "Failed password" in line:
                    match = re.search(
                        r"from (\d+\.\d+\.\d+\.\d+)",
                        line
                    )

                    if match:
                        ip = match.group(1)
                        failed_attempts[ip] += 1

        print("\n===== SOC LOG ANALYZER =====")
        print("\nFailed Login Attempts:")

        for ip, count in failed_attempts.most_common():
            print(f"IP: {ip} | Attempts: {count}")

            if count >= 5:
                print("WARNING: Suspicious activity detected!")

    except FileNotFoundError:
        print("Error: Log file not found.")
    return failed_attempts

if __name__ == "__main__":
    analyze_logs("auth.log")

