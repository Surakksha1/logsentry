# LogSentry

A small Python tool that reads authentication logs, finds brute-force
and password-spraying attacks, and saves the alerts to CSV and JSON.

## What it does

- Reads two log formats: a simple custom format and Linux `auth.log` (sshd) lines
- Shows the top 5 IPs and users with failed logins
- **Rule 1 (brute-force):** flags an IP with 5 or more failures within 2 minutes
- **Rule 2 (password spraying):** flags an IP that fails with 5 or more
  different usernames within 30 minutes
- Saves alerts to `alerts.csv` and `alerts.json`
- Prints clean summary tables in the terminal
- Shows clear messages for a missing file, an empty file, or the wrong format

The threshold and time windows are settings at the top of `detector.py`.

## How to run

```
python detector.py
python detector.py --format linux
python detector.py --format simple --file my_log.log
```

| Option | Meaning |
|---|---|
| `--format` | `simple` (default) or `linux` |
| `--file` | Log file to read. If you skip it, each format uses its own sample file. |

## Log formats

Simple format:

```
2026-11-22 10:00:05 LOGIN user=admin ip=192.168.1.200 status=FAILED
```

Linux auth.log format:

```
Nov 22 10:00:05 myvm sshd[1201]: Failed password for invalid user admin from 192.168.1.200 port 51234 ssh2
```

Linux logs have no year, so the parser uses 2026 by default.

## Output files

Each alert has: time, IP, user(s), count and rule name.

- `alerts.csv` (opens in Excel)
- `alerts.json`

These files hold the result of the last run.

## Files

| File | What it is |
|---|---|
| `detector.py` | Main program: parsers, rules, export, tables |
| `logsentry.py` | Week 1: simple log parser and counter |
| `make_log.py` | Makes the fake simple-format log |
| `show_logins.py` | Week 1 extra: lists successful and failed logins |
| `sample_auth.log` | Fake log in the simple format |
| `sample_linux_auth.log` | Fake log in the Linux auth.log format |
| `test_detector.py`, `test_week3.py` | Tests |

## How to run the tests

```
pip install pytest
python -m pytest
```

## Data and privacy

All sample logs are generated. They use made-up usernames and private
IP addresses (192.168.1.x). No real personal data is in this repo.

## Legal and Ethical Note
Scanning or attacking systems you do not own, or do not have written
permission to test, is illegal. This project uses only generated
sample logs with made-up users and private IP addresses.