counts = {}
THRESHOLD = 5  # Set the threshold for failed login attempts


with open("auth.log") as file:
    for line in file:
        if "Failed password" in line:
            words = line.split()
            ip = words[10]  # the IP address is item 10 (python counts from 0)
            counts[ip] = counts.get(ip, 0) + 1
        
            time_text = words[2]  # the time, e.g. 09:02:10
            h, m, s = time_text.split(":")
            seconds = int(h) * 3600 + int(m) * 60 + int(s)
            print(ip, time_text, seconds)  # test line, we'll remove it later 
        if "Accepted password" in line:
            words = line.split()
            ip = words[10]
            if counts.get(ip, 0) >= THRESHOLD:
                print(f"CRITICAL: {ip} logged in after {counts[ip]} failed attempts, account may be compromised")


for ip, count in counts.items():
    if count >= THRESHOLD:
        print(f"ALERT: {ip} had {count} failed logins, possible brute force")