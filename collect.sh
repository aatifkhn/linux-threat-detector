#!/bin/bash
sudo grep -E "sshd-session\[.*(Failed|Accepted) password" /var/log/auth.log > ssh_events.log
