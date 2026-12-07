
import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---- settings (change them here) ----
THRESHOLD = 5              # Rule 1: how many failures is too many
WINDOW_MINUTES = 2         # Rule 1: inside how many minutes
SPRAY_USERS = 5            # Rule 2: how many different usernames is too many
SPRAY_WINDOW_MINUTES = 30  # Rule 2: inside how many minutes
# -------------------------------------

# the default file for each format
DEFAULT_FILES = {
    "simple": "sample_auth.log",
    "linux": "sample_linux_auth.log",
}

# the columns of the alert files
ALERT_FIELDS = ["time", "ip", "user", "count", "rule"]

# ---- Parser 1: our simple log format ----
pattern = re.compile(
    r"(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"LOGIN user=(?P<user>\S+) "
    r"ip=(?P<ip>\d+\.\d+\.\d+\.\d+) "
    r"status=(?P<status>SUCCESS|FAILED)"
)


def parse_lines(lines):
    """Turn simple-format log lines into a list of events, oldest first."""
    events = []
    for line in lines:
        match = pattern.search(line.strip())
        if match:
            entry = match.groupdict()
            entry["time"] = datetime.strptime(entry["time"], "%Y-%m-%d %H:%M:%S")
            events.append(entry)
    events.sort(key=lambda e: e["time"])
    return events


# ---- Parser 2: Linux auth.log format ----
linux_pattern = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for "
    r"(?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d+\.\d+\.\d+\.\d+) port \d+"
)


def parse_linux_lines(lines, year=2026):
    """Turn Linux auth.log lines into a list of events, oldest first."""
    events = []
    for line in lines:
        match = linux_pattern.search(line.strip())
        if match:
            text = f"{year} {match['month']} {match['day']} {match['clock']}"
            events.append({
                "time": datetime.strptime(text, "%Y %b %d %H:%M:%S"),
                "user": match["user"],
                "ip": match["ip"],
                "status": "FAILED" if match["result"] == "Failed" else "SUCCESS",
            })
    events.sort(key=lambda e: e["time"])
    return events


# choose the parser by name
PARSERS = {
    "simple": parse_lines,
    "linux": parse_linux_lines,
}


# ---- Safe file reading ----
def load_lines(path):
    """Read a file safely. Print a clear message and stop if there is a problem."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: file not found: {path}")
        print("Check the file name and the folder, or use --file to give the right path.")
        sys.exit(1)
    except PermissionError:
        print(f"Error: no permission to read: {path}")
        print("On Linux you may need to run the command with sudo.")
        sys.exit(1)
    except IsADirectoryError:
        print(f"Error: this is a folder, not a file: {path}")
        sys.exit(1)
    except OSError as error:
        print(f"Error: could not read {path}: {error}")
        sys.exit(1)

    if not any(line.strip() for line in lines):
        print(f"Error: the file is empty: {path}")
        sys.exit(1)

    return lines


# ---- Rules (they return full alerts) ----
def find_bruteforce_alerts(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    """Return one alert for each IP with `threshold` or more failures in the window."""
    window = timedelta(minutes=window_minutes)
    failures = defaultdict(list)
    for e in events:
        if e["status"] == "FAILED":
            failures[e["ip"]].append((e["time"], e["user"]))

    alerts = []
    for ip, items in failures.items():
        start = 0
        best = None
        for end in range(len(items)):
            while items[end][0] - items[start][0] > window:
                start += 1
            count = end - start + 1
            if count >= threshold and (best is None or count > best["count"]):
                users = sorted({u for _, u in items[start:end + 1]})
                best = {
                    "time": items[start][0].strftime("%Y-%m-%d %H:%M:%S"),
                    "ip": ip,
                    "user": ";".join(users),
                    "count": count,
                    "rule": "brute-force",
                }
        if best:
            alerts.append(best)
    return alerts


def find_spraying_alerts(events, spray_users=SPRAY_USERS, window_minutes=SPRAY_WINDOW_MINUTES):
    """Return one alert for each IP that failed with many different usernames."""
    window = timedelta(minutes=window_minutes)
    failures = defaultdict(list)
    for e in events:
        if e["status"] == "FAILED":
            failures[e["ip"]].append((e["time"], e["user"]))

    alerts = []
    for ip, items in failures.items():
        best = None
        for first_time, _ in items:
            users = {u for t, u in items if timedelta(0) <= t - first_time <= window}
            if len(users) >= spray_users and (best is None or len(users) > best["count"]):
                best = {
                    "time": first_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "ip": ip,
                    "user": ";".join(sorted(users)),
                    "count": len(users),
                    "rule": "password-spraying",
                }
        if best:
            alerts.append(best)
    return alerts


# these two keep the old behavior: they return only the IPs
def find_bruteforce(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    return [a["ip"] for a in find_bruteforce_alerts(events, threshold, window_minutes)]


def find_spraying(events, spray_users=SPRAY_USERS, window_minutes=SPRAY_WINDOW_MINUTES):
    return [a["ip"] for a in find_spraying_alerts(events, spray_users, window_minutes)]


# ---- Export ----
def save_alerts(alerts, csv_path="alerts.csv", json_path="alerts.json"):
    """Write the alerts to a CSV file and a JSON file."""
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
            writer.writeheader()
            writer.writerows(alerts)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(alerts, f, indent=2)
    except OSError as error:
        print(f"Error: could not save the alerts: {error}")
        print("If the file is open in another program (like Excel), close it and try again.")
        sys.exit(1)


# ---- Terminal table ----
def print_table(title, headers, rows):
    """Print a neat table with borders."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))

    border = "+-" + "-+-".join("-" * w for w in widths) + "-+"

    def make_row(cells):
        return "| " + " | ".join(str(c).ljust(widths[i]) for i, c in enumerate(cells)) + " |"

    print(title)
    print(border)
    print(make_row(headers))
    print(border)
    for row in rows:
        print(make_row(row))
    print(border)
    print()


def main():
    parser = argparse.ArgumentParser(description="LogSentry: find brute-force attacks in login logs")
    parser.add_argument("--format", choices=["simple", "linux"], default="simple",
                        help="log format: simple or linux (default: simple)")
    parser.add_argument("--file", default=None,
                        help="log file to read (default depends on the format)")
    args = parser.parse_args()

    log_file = args.file or DEFAULT_FILES[args.format]

    lines = load_lines(log_file)
    events = PARSERS[args.format](lines)

    total_lines = sum(1 for line in lines if line.strip())
    skipped = total_lines - len(events)

    if not events:
        print(f"Error: no valid '{args.format}' lines found in {log_file}.")
        print("Did you choose the right --format?")
        sys.exit(1)

    failed_per_ip = Counter()
    failed_per_user = Counter()
    success_count = 0
    for e in events:
        if e["status"] == "FAILED":
            failed_per_ip[e["ip"]] += 1
            failed_per_user[e["user"]] += 1
        else:
            success_count += 1
    failed_count = sum(failed_per_ip.values())

    alerts = find_bruteforce_alerts(events) + find_spraying_alerts(events)
    save_alerts(alerts)

    print()
    print_table("LOGSENTRY SUMMARY", ["Item", "Value"], [
        ["Format", args.format],
        ["File", log_file],
        ["Lines read", total_lines],
        ["Parsed", len(events)],
        ["Skipped", skipped],
        ["Successful logins", success_count],
        ["Failed logins", failed_count],
        ["Alerts", len(alerts)],
    ])

    print_table("TOP 5 IPs WITH FAILED LOGINS", ["IP", "Failed logins"],
                [[ip, count] for ip, count in failed_per_ip.most_common(5)])

    print_table("TOP 5 USERS WITH FAILED LOGINS", ["User", "Failed logins"],
                [[user, count] for user, count in failed_per_user.most_common(5)])

    if alerts:
        print_table("ALERTS", ["Rule", "IP", "Count", "First seen", "Users"],
                    [[a["rule"], a["ip"], a["count"], a["time"], a["user"]] for a in alerts])
    else:
        print("ALERTS")
        print("No alerts found.")
        print()

    print("Saved alerts to alerts.csv and alerts.json")


if __name__ == "__main__":
    main()