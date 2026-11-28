
import re
from collections import Counter

LOG_FILE = "auth.log"
THRESHOLD = 5


def analyze_logs():
    failed_ips = []

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        for line in file:
            if "Failed password" in line:
                match = re.search(r"from (\d{1,3}(?:\.\d{1,3}){3})", line)

                if match:
                    ip = match.group(1)
                    failed_ips.append(ip)

    results = Counter(failed_ips)

    print("SSH Authentication Analysis")
    print("-" * 35)

    if not results:
        print("No failed SSH attempts found.")
        return

    for ip, count in results.most_common():
        print(f"{ip}: {count} failed attempts")

        if count >= THRESHOLD:
            print(f"WARNING: Suspicious activity from {ip}")


if __name__ == "__main__":
    analyze_logs()
