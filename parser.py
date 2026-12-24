with open("sample_auth.txt") as f:
    for line in f:
        s = line.split()
        i = s.index("from")
        print(f"Username:", s[i-1])
        print(f"IP Address:", s[i+1])