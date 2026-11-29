# LogSentry

A small Python tool that reads an authentication log, finds suspicious
login behavior, and flags it.

## Week 1: Log parser
`logsentry.py` reads `sample_auth.log` and extracts the time, username,
IP address and result of each login. It counts successful, failed and
skipped (bad) lines.

## Week 2: Brute-force detector
`detector.py` looks for attacks in the log:

- **Top 5** IPs and users with the most failed logins
- **Rule 1 (brute-force):** flag an IP with 5 or more failures within 2 minutes
- **Rule 2 (password spraying):** flag an IP that fails with 5 or more
  different usernames within 30 minutes

The threshold and time windows are settings at the top of `detector.py`.

## How to run

```
python make_log.py
python logsentry.py
python detector.py
```

`make_log.py` makes the sample log. Run it only once, because it
overwrites the file.

## How to run the tests

```
pip install pytest
python -m pytest
```

## Legal and Ethical Note
Scanning or attacking systems you do not own, or do not have written
permission to test, is illegal. This project uses only generated
sample logs with made-up users and private IP addresses.