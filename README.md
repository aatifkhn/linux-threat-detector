# Linux Threat Detector

A tool that reads SSH login logs from a Linux server, stores them in MySQL, detects password-guessing attacks and raises alerts.

**Status:** SSH detection working and tested against a Hydra attack in my own lab.

## Why this project

Attacks leave traces in Linux logs, but the logs are long and hard to check by hand. This tool finds the suspicious patterns automatically.

## How it works

```
/var/log/auth.log -> collect.sh -> parser.py -> MySQL -> detect.py -> alerts
```

| File | What it does |
|---|---|
| `collect.sh` | Saves SSH login lines from `auth.log` to `ssh_events.log` |
| `parser.py` | Extracts time, result, username and source IP, and stores them without duplicates |
| `schema.sql` | Creates the database with the `events` and `alerts` tables |
| `detect.py` | Runs the detection rules, prints alerts and saves them to `report.txt` and MySQL |
| `sample_auth.txt` | Example log lines from my lab |

## Detection rules

| Rule | Severity | Raised when |
|---|---|---|
| Brute force | MEDIUM | One IP has 3 or more failed logins within 5 minutes |
| Success after failures | HIGH | A login succeeds after 3 or more failures from the same IP in the previous 5 minutes |
| Username guessing | MEDIUM | One IP fails with 3 or more different usernames within 5 minutes |

For brute force and username guessing, windows that start within 5 minutes of the previous one are grouped into a single alert.

## Setup

Needs Ubuntu Server with SSH running.

1. Install the requirements:

   ```bash
   sudo apt install mysql-server python3-pymysql python3-dotenv
   ```

2. Create the database and tables:

   ```bash
   sudo mysql < schema.sql
   ```

3. Create a database user (run inside `sudo mysql`):

   ```sql
   CREATE USER 'detector'@'localhost' IDENTIFIED BY 'CHOOSE_A_PASSWORD';
   GRANT ALL PRIVILEGES ON threat_detector.* TO 'detector'@'localhost';
   ```

4. Create a `.env` file in the project folder:

   ```
   DB_PASSWORD="CHOOSE_A_PASSWORD"
   ```

## Usage

Run these from the project folder:

```bash
./collect.sh
python3 parser.py
python3 detect.py
```

## Testing

- **Lab:** Kali Linux (attacker) and Ubuntu Server (target) as VMware virtual machines
- **Attack:** Hydra against a temporary test account with a weak password
- **Result:** the detector raised both the brute force and the success-after-failures alerts

```
MEDIUM: brute force attack from 192.168.52.128 starting at 2026-12-26 14:54:07.001287 with 7 failures
HIGH: login succeeded from 192.168.52.128 at 2026-12-26 14:54:10.017308 after 5 failures
```

## Current limitations

- Runs manually, not as live monitoring
- Checks SSH password logins only
- Reads the current `auth.log`, not older rotated logs
- Thresholds are fixed in the code

## Planned

- [ ] Sudo misuse detection
- [ ] New user accounts and group changes
- [ ] MITRE ATT&CK mapping
- [ ] Live monitoring
- [ ] Dashboard and CSV export

## Tech stack

Bash, Python, MySQL

## Disclaimer

This project is for learning and defence. All testing is done only on my own lab machines..