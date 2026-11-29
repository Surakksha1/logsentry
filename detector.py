import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---- settings (change them here) ----
THRESHOLD = 5              # Rule 1: how many failures is too many
WINDOW_MINUTES = 2         # Rule 1: inside how many minutes
SPRAY_USERS = 5            # Rule 2: how many different usernames is too many
SPRAY_WINDOW_MINUTES = 30  # Rule 2: inside how many minutes
LOG_FILE = "sample_auth.log"
# -------------------------------------

pattern = re.compile(
    r"(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"LOGIN user=(?P<user>\S+) "
    r"ip=(?P<ip>\d+\.\d+\.\d+\.\d+) "
    r"status=(?P<status>SUCCESS|FAILED)"
)


def parse_lines(lines):
    """Turn log lines into a list of events, oldest first."""
    events = []
    for line in lines:
        match = pattern.search(line.strip())
        if match:
            entry = match.groupdict()
            entry["time"] = datetime.strptime(entry["time"], "%Y-%m-%d %H:%M:%S")
            events.append(entry)
    events.sort(key=lambda e: e["time"])
    return events


def find_bruteforce(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    """Return IPs with `threshold` or more failures inside the time window."""
    window = timedelta(minutes=window_minutes)
    failed_times = defaultdict(list)
    for e in events:
        if e["status"] == "FAILED":
            failed_times[e["ip"]].append(e["time"])

    flagged = []
    for ip, times in failed_times.items():
        start = 0
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            if end - start + 1 >= threshold:
                flagged.append(ip)
                break
    return flagged


def find_spraying(events, spray_users=SPRAY_USERS, window_minutes=SPRAY_WINDOW_MINUTES):
    """Return IPs that failed with `spray_users` or more different usernames."""
    window = timedelta(minutes=window_minutes)
    failed_users = defaultdict(list)
    for e in events:
        if e["status"] == "FAILED":
            failed_users[e["ip"]].append((e["time"], e["user"]))

    flagged = []
    for ip, items in failed_users.items():
        for first_time, _ in items:
            users_in_window = set()
            for t, u in items:
                if timedelta(0) <= t - first_time <= window:
                    users_in_window.add(u)
            if len(users_in_window) >= spray_users:
                flagged.append(ip)
                break
    return flagged


def main():
    with open(LOG_FILE, "r") as f:
        events = parse_lines(f)

    failed_per_ip = Counter()
    failed_per_user = Counter()
    for e in events:
        if e["status"] == "FAILED":
            failed_per_ip[e["ip"]] += 1
            failed_per_user[e["user"]] += 1

    print("TOP 5 IPs WITH FAILED LOGINS:")
    for ip, count in failed_per_ip.most_common(5):
        print(ip, "->", count)

    print()
    print("TOP 5 USERS WITH FAILED LOGINS:")
    for user, count in failed_per_user.most_common(5):
        print(user, "->", count)

    print()
    print("RULE 1 - FLAGGED IPs (brute-force):")
    flagged = find_bruteforce(events)
    if flagged:
        for ip in flagged:
            print("ALERT:", ip, "had", THRESHOLD, "or more failures within", WINDOW_MINUTES, "minutes")
    else:
        print("None")

    print()
    print("RULE 2 - FLAGGED IPs (password spraying):")
    spray_flagged = find_spraying(events)
    if spray_flagged:
        for ip in spray_flagged:
            print("ALERT:", ip, "failed with", SPRAY_USERS, "or more different usernames within", SPRAY_WINDOW_MINUTES, "minutes")
    else:
        print("None")


if __name__ == "__main__":
    main()