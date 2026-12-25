with open("sample_auth.txt") as f:
    for line in f:
        s = line.split()

        if "from" not in s:
            continue

        i = s.index("from")

        print(f"Time:",s[0])
        print(f"Result:",s[3])
        print(f"Username:",s[i-1])
        print(f"IP Address:",s[i+1])
        
        print("-" * 10)