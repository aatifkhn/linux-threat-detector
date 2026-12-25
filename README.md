# Linux Threat Detector

A Python security monitoring tool that collects Linux security events, stores them in MySQL, detects suspicious activity and raises alerts.

**Status:** Work in progress (log collector done, building the parser)

## Why this project

Attacks often leave traces in Linux logs, but the logs are long and hard to check by hand. This tool is meant to find suspicious activity in them and raise an alert.

## How it will work

1. A Bash script collects security events from Linux logs.
2. Python parses each event: time, username, source IP and result.
3. The events are stored in MySQL.
4. Detection rules look for suspicious patterns.
5. Alerts and reports show what was found.

## Planned features

- [ ] SSH brute-force detection
- [ ] Successful login after repeated failures
- [ ] Many usernames tried from one IP
- [ ] Failed or unusual sudo use
- [ ] New user accounts and group changes
- [ ] Live monitoring
- [ ] Reports and dashboard

## Tech stack

Bash, Python, MySQL

## Lab setup

- Attacker: Kali Linux
- Target: Ubuntu Server
- Both run as VMware virtual machines

## Database setup

1. Create the database and table:

   ```bash
   sudo mysql < schema.sql
   ```

2. Create a database user (run inside `sudo mysql`):

   ```sql
   CREATE USER 'detector'@'localhost' IDENTIFIED BY 'CHOOSE_A_PASSWORD';
   GRANT ALL PRIVILEGES ON threat_detector.* TO 'detector'@'localhost';
   ```

3. Create a `.env` file in the project folder:

   ```
   DB_PASSWORD="CHOOSE_A_PASSWORD"
   ```

## Disclaimer

This project is for learning and defence. All testing is done only on my own lab machines.
