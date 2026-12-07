import csv
import json

import pytest

from detector import (
    find_bruteforce,
    find_bruteforce_alerts,
    load_lines,
    parse_linux_lines,
    parse_lines,
    save_alerts,
)


def make_line(time, user, ip, status="FAILED"):
    return f"2026-11-22 {time} LOGIN user={user} ip={ip} status={status}"


def make_linux_line(clock, user, ip, result="Failed"):
    return f"Nov 22 {clock} myvm sshd[1200]: {result} password for {user} from {ip} port 50000 ssh2"


# ---- Linux parser ----
def test_linux_failed_line_is_parsed():
    events = parse_linux_lines([make_linux_line("10:00:05", "alice", "10.0.0.1")])
    assert len(events) == 1
    assert events[0]["user"] == "alice"
    assert events[0]["ip"] == "10.0.0.1"
    assert events[0]["status"] == "FAILED"


def test_linux_invalid_user_name_is_clean():
    line = "Nov 22 10:00:05 myvm sshd[1201]: Failed password for invalid user admin from 192.168.1.200 port 51234 ssh2"
    assert parse_linux_lines([line])[0]["user"] == "admin"


def test_linux_accepted_is_success():
    events = parse_linux_lines([make_linux_line("10:00:05", "alice", "10.0.0.1", "Accepted")])
    assert events[0]["status"] == "SUCCESS"


def test_linux_non_login_lines_are_skipped():
    lines = [
        "Nov 22 11:00:00 myvm CRON[1500]: pam_unix(cron:session): session opened for user root",
        "this is a broken line",
    ]
    assert parse_linux_lines(lines) == []


def test_linux_burst_is_flagged():
    lines = [
        make_linux_line("10:00:00", "admin", "10.0.0.1"),
        make_linux_line("10:00:10", "root", "10.0.0.1"),
        make_linux_line("10:00:20", "test", "10.0.0.1"),
        make_linux_line("10:00:30", "guest", "10.0.0.1"),
        make_linux_line("10:00:40", "alice", "10.0.0.1"),
    ]
    assert find_bruteforce(parse_linux_lines(lines)) == ["10.0.0.1"]


# ---- Alerts ----
def test_alert_has_all_fields():
    lines = [
        make_line("10:00:00", "admin", "10.0.0.1"),
        make_line("10:00:10", "root", "10.0.0.1"),
        make_line("10:00:20", "test", "10.0.0.1"),
        make_line("10:00:30", "guest", "10.0.0.1"),
        make_line("10:00:40", "admin", "10.0.0.1"),
    ]
    alerts = find_bruteforce_alerts(parse_lines(lines))
    assert len(alerts) == 1
    assert set(alerts[0]) == {"time", "ip", "user", "count", "rule"}
    assert alerts[0]["ip"] == "10.0.0.1"
    assert alerts[0]["count"] == 5
    assert alerts[0]["rule"] == "brute-force"


# ---- Export ----
def test_alerts_are_saved_to_csv_and_json(tmp_path):
    alerts = [{
        "time": "2026-11-22 10:00:00",
        "ip": "10.0.0.1",
        "user": "bob",
        "count": 5,
        "rule": "brute-force",
    }]
    csv_path = tmp_path / "alerts.csv"
    json_path = tmp_path / "alerts.json"
    save_alerts(alerts, str(csv_path), str(json_path))

    with open(csv_path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["ip"] == "10.0.0.1"
    assert rows[0]["count"] == "5"

    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)
    assert data[0]["rule"] == "brute-force"
    assert data[0]["count"] == 5


# ---- Error messages ----
def test_missing_file_prints_message(capsys):
    with pytest.raises(SystemExit):
        load_lines("no_such_file.log")
    assert "file not found" in capsys.readouterr().out


def test_empty_file_prints_message(tmp_path, capsys):
    empty = tmp_path / "empty.log"
    empty.write_text("")
    with pytest.raises(SystemExit):
        load_lines(str(empty))
    assert "empty" in capsys.readouterr().out