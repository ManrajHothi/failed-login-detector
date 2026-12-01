counts = {}
alerted = []  # list of IPs that have already triggered an alert
report = []  # list of IPs that have already triggered a report
THRESHOLD = 5  # Set the threshold for failed login attempts
WINDOW = 600  # 10 minutes in seconds
fail_times = {}  # each IP's list of fail times


with open("auth.log") as file:
    for line in file:
        if "Failed password" in line:
            words = line.split()
            ip = words[10]  # the IP address is item 10 (python counts from 0)
            counts[ip] = counts.get(ip, 0) + 1

            time_text = words[2]  # the time, e.g. 09:02:10
            h, m, s = time_text.split(":")
            seconds = int(h) * 3600 + int(m) * 60 + int(s)
            times = fail_times.get(ip, [])
            times.append(seconds)
            recent = []
            for t in times:
                if seconds - t <= WINDOW:
                    recent.append(t)
            fail_times[ip] = recent
            if len(recent) >= THRESHOLD and ip not in alerted:
                print(f"ALERT: {ip} had {len(recent)} failed logins in the last 10 minutes, possible brute force")
                alerted.append(ip)
                report.append(f"T1110 Brute Force | {ip} | {len(recent)} failed logins in 10 minutes")
        if "Accepted password" in line:
            words = line.split()
            ip = words[10]
            if counts.get(ip, 0) >= THRESHOLD:
                print(f"CRITICAL: {ip} logged in after {counts[ip]} failed attempts, account may be compromised")

with open("report.txt", "w") as out:
    for item in report:
        out.write(item + "\n")