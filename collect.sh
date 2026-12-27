#!/bin/bash
sudo grep -h -E "sshd-session\[.*(Failed|Accepted) password" /var/log/auth.log.1 /var/log/auth.log > ssh_events.log
sudo grep -h -E "pam_unix\(sudo:auth\): authentication failure|sudo: .*COMMAND=" /var/log/auth.log.1 /var/log/auth.log > sudo_events.log