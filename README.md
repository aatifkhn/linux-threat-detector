# Linux Threat Detector

A tool that reads SSH and sudo logs from a Linux server, stores the events in MySQL, detects suspicious activity and raises alerts.

**Status:** 8 detection rules working, tested in my own lab.

## Why this project

Attacks leave traces in Linux logs, but the logs are long and hard to check by hand. This tool finds the suspicious patterns automatically.

## How it works

```
/var/log/auth.log -> collect.sh -> parser.py      -> MySQL -> detect.py -> alerts
                                   sudo_parser.py
```

| File | What it does |
|---|---|
| `collect.sh` | Saves SSH login lines to `ssh_events.log` and sudo lines to `sudo_events.log`, from `auth.log` and `auth.log.1` |
| `parser.py` | Extracts time, result, username and source IP from SSH lines and stores them |
| `sudo_parser.py` | Extracts time, username and command (or failed attempt) from sudo lines and stores them |
| `schema.sql` | Creates the database with the `events`, `sudo_events` and `alerts` tables |
| `detect.py` | Runs the detection rules, prints alerts and saves them to `report.txt` and MySQL |
| `sample_auth.txt` | Example SSH log lines from my lab, including bad lines used to test the parser |

Running the scripts again does not store the same event or alert twice.

## Detection rules

### SSH

| Rule | Severity | Raised when |
|---|---|---|
| Brute force | MEDIUM | One IP has 3 or more failed logins within 5 minutes |
| Success after failures | HIGH | A login succeeds after 3 or more failures from the same IP in the previous 5 minutes |
| Username guessing | MEDIUM | One IP fails with 3 or more different usernames within 5 minutes |

### sudo

| Rule | Severity | Raised when |
|---|---|---|
| Repeated sudo failures | MEDIUM | One user has 3 or more failed sudo attempts within 5 minutes |
| Log tampering | HIGH | `rm`, `truncate` or `shred` is run with sudo on a path containing `/var/log` |
| Privilege change | HIGH | `usermod`, `gpasswd`, `deluser` or `visudo` is run with sudo |
| Root shell | HIGH | A root shell is opened with `sudo -i` or `sudo su` |
| New user | HIGH | `useradd` or `adduser` is run with sudo |

For brute force, username guessing and repeated sudo failures, windows that start within 5 minutes of the previous one are grouped into a single alert. The other sudo rules raise one alert per command.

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
python3 sudo_parser.py
python3 detect.py
```

## Testing

All testing was done on two VMware virtual machines: Kali Linux (attacker) and Ubuntu Server (target).

- **SSH rules:** a Hydra attack against a temporary test account, plus failed logins with fake usernames
- **sudo rules:** wrong passwords on purpose, commands on a dummy log file, changes to a temporary user, and opening root shells

Example alerts:

```
MEDIUM: brute force attack from 192.168.52.128 starting at 2026-12-26 14:54:07.001287 with 7 failures
HIGH: login succeeded from 192.168.52.128 at 2026-12-26 14:54:10.017308 after 5 failures
MEDIUM: sudo failure from aatif starting at 2026-12-28 08:18:36.762438 with 3 failures
HIGH: log tampering from aatif starting at 2026-12-28 09:00:15.762079 using command /usr/bin/rm /var/log/test.log
HIGH: root shell was opened by aatif at 2026-12-28 09:35:39.390468 using command /usr/bin/bash
```

## Current limitations

- Runs manually, not as live monitoring
- Checks SSH password logins only, not key logins
- Reads `auth.log` and `auth.log.1`, not older compressed logs
- Thresholds are fixed in the code
- A grouped alert shows the count from its first 5-minute window, not the total for the whole attack
- Log tampering is missed if the command does not contain `/var/log` (for example `cd /var/log` and then `sudo rm auth.log`), or if another tool is used to change a log
- Root shells opened in other ways (for example with a different shell) are not detected
- Commands typed inside a root shell are not logged by sudo, so the tool cannot see them
- Normal admin work also raises alerts, so each alert needs a human to check it

## Planned

- [ ] MITRE ATT&CK mapping
- [ ] Live monitoring
- [ ] Dashboard and CSV export

## Tech stack

Bash, Python, MySQL

## Disclaimer

This project is for learning and defence. All testing is done only on my own lab machines.