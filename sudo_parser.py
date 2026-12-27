with open("sudo_events.log") as f:
    for line in f:
        s = line.split()

        if "COMMAND=" in line:
            print("Time:", s[0])
            print("Username:", s[3])
            print("Command:", line.split("COMMAND=",1)[1].strip())
            print("-" * 10)

        elif "authentication failure" in line:
            after = line.split("ruser=", 1)[1]
            print("Time:", s[0])
            print("Result: Failed")
            print("Username:", after.split()[0])
            print("-" * 10)