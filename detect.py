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
        print(row[0], row[1], row[2])
    elif time - last_seen[ip] > timedelta(minutes=5):
        print(row[0], row[1], row[2])

    last_seen[ip] = time

conn.close()