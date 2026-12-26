import os                          
import pymysql                     
from dotenv import load_dotenv     

load_dotenv()                      

conn = pymysql.connect(            
    host="localhost",
    user="detector",
    password=os.getenv("DB_PASSWORD"),
    database="threat_detector",
)
cursor = conn.cursor()             

with open("sample_auth.txt") as f:
    for line in f:
        s = line.split()

        if (len(s) < 4) or (s[3] not in ["Failed", "Accepted"]) or ("from" not in s):
            continue

        i = s.index("from")

        print("Time:", s[0])
        print("Result:", s[3])
        print("Username:", s[i-1])
        print("IP Address:", s[i+1])
        print("-" * 10)

        cursor.execute(            
            "INSERT IGNORE INTO events (event_time, result, username, source_ip) VALUES (%s, %s, %s, %s)",
            (s[0][0:26], s[3], s[i-1], s[i+1]),
        )

conn.commit()                      
conn.close()                      