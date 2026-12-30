import os
import pymysql
from dotenv import load_dotenv
from datetime import timedelta

load_dotenv()

conn = pymysql.connect(
    host="localhost",
    user="detector",
    password=os.getenv("DB_PASSWORD"),
    database="threat_detector",
)
cursor = conn.cursor()

out = open("report.txt", "w")

cursor.execute("""SELECT a.source_ip, a.event_time, COUNT(*) AS total
FROM events AS a
JOIN events AS b
  ON b.source_ip = a.source_ip
  WHERE b.result = 'Failed' AND a.result = 'Failed'
  AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL 5 MINUTE
GROUP BY a.id
HAVING COUNT(*) >= 3
ORDER BY a.source_ip, a.event_time""")

last_seen = {}

for row in cursor.fetchall():
    ip = row[0]
    time = row[1]

    if ip not in last_seen:
        message = f"MEDIUM: brute force attack from {row[0]} starting at {row[1]} with {row[2]} failures"
        print(message)
        print(message, file=out)
        cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, source_ip, event_time, total) VALUES (%s, %s, %s, %s, %s)",
        ("brute_force", "MEDIUM", row[0], row[1], row[2]))

    elif time - last_seen[ip] > timedelta(minutes=5):
        message = f"MEDIUM: brute force attack from {row[0]} starting at {row[1]} with {row[2]} failures"
        print(message)
        print(message, file=out)
        cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, source_ip, event_time, total) VALUES (%s, %s, %s, %s, %s)",
        ("brute_force", "MEDIUM", row[0], row[1], row[2]))

    last_seen[ip] = time

cursor.execute("""SELECT a.source_ip, a.event_time, COUNT(*) AS total
FROM events AS a
JOIN events AS b
  ON b.source_ip = a.source_ip
  WHERE b.result = 'Failed' AND a.result = 'Accepted'
  AND b.event_time BETWEEN a.event_time - INTERVAL 5 MINUTE AND a.event_time
GROUP BY a.id
HAVING COUNT(*) >= 3
ORDER BY a.source_ip, a.event_time""")

for row in cursor.fetchall():
    message = f"HIGH: login succeeded from {row[0]} at {row[1]} after {row[2]} failures"
    print(message)
    print(message, file=out)

    cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, source_ip, event_time, total) VALUES (%s, %s, %s, %s, %s)",
    ("success_after_failures", "HIGH", row[0], row[1], row[2]))

cursor.execute("""SELECT a.source_ip, a.event_time, COUNT(DISTINCT b.username) AS total
FROM events AS a
JOIN events AS b
  ON b.source_ip = a.source_ip
  WHERE b.result = 'Failed' AND a.result = 'Failed'
  AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL 5 MINUTE
GROUP BY a.id
HAVING COUNT(DISTINCT b.username) >= 3
ORDER BY a.source_ip, a.event_time""")

last_seen_users = {}

for row in cursor.fetchall():
    ip = row[0]
    time = row[1]

    if ip not in last_seen_users:
        message = f"MEDIUM: username guessing from {row[0]} starting at {row[1]} with {row[2]} different usernames"
        print(message)
        print(message, file=out)
        cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, source_ip, event_time, total) VALUES (%s, %s, %s, %s, %s)",
        ("username_guessing", "MEDIUM", row[0], row[1], row[2]))
        
    elif time - last_seen_users[ip] > timedelta(minutes=5):
        message = f"MEDIUM: username guessing from {row[0]} starting at {row[1]} with {row[2]} different usernames"
        print(message)
        print(message, file=out)
        cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, source_ip, event_time, total) VALUES (%s, %s, %s, %s, %s)",
        ("username_guessing", "MEDIUM", row[0], row[1], row[2]))

    last_seen_users[ip] = time

cursor.execute("""SELECT a.username, a.event_time, COUNT(*) AS total
FROM sudo_events AS a
JOIN sudo_events AS b
 ON b.username = a.username
 WHERE a.result = 'Failed' AND b.result = 'Failed'
 AND b.event_time BETWEEN a.event_time AND a.event_time + INTERVAL 5 MINUTE
GROUP BY a.id
HAVING COUNT(*) >= 3
ORDER BY a.username, a.event_time;""")

last_seen_sudo = {}

for row in cursor.fetchall():
    username = row[0]
    time = row[1]

    if username not in last_seen_sudo:
        message = f"MEDIUM: sudo failure from {row[0]} starting at {row[1]} with {row[2]} failures"
        print(message)
        print(message, file=out)
        cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, username, event_time, total) VALUES (%s, %s, %s, %s, %s)",
        ("sudo_failure", "MEDIUM", row[0], row[1], row[2]))

    elif time - last_seen_sudo[username] > timedelta(minutes=5):
        message = f"MEDIUM: sudo failure from {row[0]} starting at {row[1]} with {row[2]} failures"
        print(message)
        print(message, file=out)
        cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, username, event_time, total) VALUES (%s, %s, %s, %s, %s)",
        ("sudo_failure", "MEDIUM", row[0], row[1], row[2]))

    last_seen_sudo[username] = time

cursor.execute("""SELECT username, event_time, command
FROM sudo_events
WHERE command LIKE '%/var/log%'
  AND (command LIKE '%/rm %' OR command LIKE '%/truncate %' OR command LIKE '%/shred %')
ORDER BY event_time;""")

for row in cursor.fetchall():

    message = f"HIGH: log tampering from {row[0]} starting at {row[1]} using command {row[2]}"
    print(message)
    print(message, file=out)
    cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, username, event_time, total) VALUES (%s, %s, %s, %s, %s)",
    ("log_tampering", "HIGH", row[0], row[1], 1))

cursor.execute("""SELECT username, event_time, command
FROM sudo_events
WHERE command LIKE '%/usermod %'
   OR command LIKE '%/gpasswd %'
   OR command LIKE '%/deluser %'
   OR command LIKE '%/visudo%'
ORDER BY event_time;""")

for row in cursor.fetchall():

    message = f"HIGH: privilege change from {row[0]} at {row[1]} using command {row[2]}"
    print(message)
    print(message, file=out)
    cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, username, event_time, total) VALUES (%s, %s, %s, %s, %s)",
    ("privilege_change", "HIGH", row[0], row[1], 1))

cursor.execute("""SELECT username, event_time, command
FROM sudo_events
WHERE command = '/usr/bin/bash'
	OR command = '/usr/bin/su'
	OR command LIKE '/usr/bin/su %'
ORDER BY event_time;""")

for row in cursor.fetchall():

    message = f"HIGH: root shell was opened by {row[0]} at {row[1]} using command {row[2]}"
    print(message)
    print(message, file=out)
    cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, username, event_time, total) VALUES (%s, %s, %s, %s, %s)",
    ("root_shell", "HIGH", row[0], row[1], 1))

cursor.execute("""SELECT username, event_time, command
FROM sudo_events
WHERE command LIKE '%/useradd %'
   OR command LIKE '%/adduser %'
ORDER BY event_time;""")

for row in cursor.fetchall():

    message = f"HIGH: new user was added by {row[0]} at {row[1]} using command {row[2]}"
    print(message)
    print(message, file=out)
    cursor.execute("INSERT IGNORE INTO alerts (rule_name, severity, username, event_time, total) VALUES (%s, %s, %s, %s, %s)",
    ("new_user", "HIGH", row[0], row[1], 1))

out.close()
conn.commit()
conn.close()