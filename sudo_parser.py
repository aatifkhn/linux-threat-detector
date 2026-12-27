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

with open("sudo_events.log") as f:
    for line in f:
        s = line.split()

        if "COMMAND=" in line:
            print("Time:", s[0])
            print("Username:", s[3])
            print("Command:", line.split("COMMAND=",1)[1].strip())
            print("-" * 10)

            cursor.execute(            
                "INSERT IGNORE INTO sudo_events (event_time, username, command, result) VALUES (%s, %s, %s, %s)",
                (s[0][0:26], s[3], line.split("COMMAND=",1)[1].strip(), "Command")
            )
        
        elif "authentication failure" in line:
            after = line.split("ruser=", 1)[1]
            print("Time:", s[0])
            print("Result: Failed")
            print("Username:", after.split()[0])
            print("-" * 10)

            cursor.execute(            
                "INSERT IGNORE INTO sudo_events (event_time, result, username) VALUES (%s, %s, %s)",
                (s[0][0:26], "Failed", after.split()[0])
            )

conn.commit()                      
conn.close()                      