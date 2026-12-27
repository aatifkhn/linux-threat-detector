#!/bin/bash
sudo grep -h -E "sshd-session\[.*(Failed|Accepted) password" /var/log/auth.log.1 /var/log/auth.log > ssh_events.log