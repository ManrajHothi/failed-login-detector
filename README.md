# Failed Login Detector

A small Python script that reads a Linux SSH log and flags logins that look like a brute force attack.

I built this to understand how a security team spots someone trying to break in over SSH. At university I set up SSH keys on Cisco devices in my Network Security module, and I wanted to see the other side of it: what failed logins actually look like in a log, and how an analyst turns them into alerts.

## What it does

The script reads `auth.log` one line at a time. For every `Failed password` line it pulls out the IP address and the time, and turns the time into seconds since midnight so it can measure how far apart the failures are.

For each IP it keeps a list of recent failure times and drops anything older than 10 minutes. If an IP has 5 or more failures inside that window, it prints an ALERT, once per IP. If an IP that has already hit that point then logs in successfully, it prints a CRITICAL, because the account may now be compromised.

Every alert is also written to `report.txt` with the MITRE ATT&CK tag for brute force, T1110.

Two settings at the top of the script control it: `THRESHOLD = 5` and `WINDOW = 600` (10 minutes in seconds). Tighten them and you miss real attacks. Loosen them and you flag people who just mistyped their password.

## How to run it

You need Python 3.

```
python detector.py
```

## Example output

```
ALERT: 203.0.113.45 had 5 failed logins in the last 10 minutes, possible brute force
ALERT: 198.51.100.7 had 5 failed logins in the last 10 minutes, possible brute force
CRITICAL: 198.51.100.7 logged in after 5 failed attempts, account may be compromised
```

And the report it saves to `report.txt`:

```
T1110 Brute Force | 203.0.113.45 | 5 failed logins in 10 minutes
T1110 Brute Force | 198.51.100.7 | 5 failed logins in 10 minutes
```

The sample `auth.log` is made up for testing and only uses documentation IP ranges, not real addresses. It has four cases in it:

- `203.0.113.45` fails 6 times within two minutes. It alerts.
- `198.51.100.7` fails 5 times within two minutes, then gets in. It alerts and goes critical.
- `192.168.1.35` fails once, then logs in. No alert, it looks like a typo.
- `192.0.2.88` fails 3 times, half an hour apart. No alert, too few and too slow.

That last one is the reason the time window exists. Without it, five failures spread over a month would look the same as five failures in a minute.

## Why the alerts say "possible"

The script only sees numbers, not intent. Five quick failures could be a bot or someone who forgot their password and kept trying, so a real analyst would check before acting on it.

## What it doesn't do yet

The CRITICAL check still counts every failure in the whole log, not just the last 10 minutes. Someone who failed 5 times over several weeks and then logged in would be flagged, and they shouldn't be. It also only reads one log file in the standard `auth.log` format and only looks at password failures.

Next I want to make the CRITICAL check use the same 10 minute window, and add detection for password spraying, where one IP tries lots of different usernames.

## What I learned

How an SSH log line is laid out (time, server, service, result, username, IP). Python basics: reading files, loops, `split()`, dictionaries, lists and f-strings. How thresholds and time windows cut down false positives, and why a single signal isn't proof of anything. Writing results to a file and tagging them with a MITRE ATT&CK technique. And the git routine of add, commit, push and pull.
