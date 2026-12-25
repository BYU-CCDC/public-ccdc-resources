#!/bin/sh

# ==============================================================================
# triggers terminal broadcasts + syslog/journald alerts at 50%, 80%, 90%.
# ==============================================================================

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# Ensure root privileges
if [ "$(id -u)" -ne 0 ]; then
    printf "\033[31mError: Run this script as root (sudo).\033[0m\n" >&2
    exit 1
fi

# 1. Self-Installation Logic (Copy to permanent path & set up cron persistence)
INSTALL_PATH="/usr/local/sbin/ccdc_disk_monitor.sh"
CURRENT_PATH=$(readlink -f "$0" 2>/dev/null || realpath "$0" 2>/dev/null || echo "$0")

if [ "$CURRENT_PATH" != "$INSTALL_PATH" ]; then
    mkdir -p /usr/local/sbin
    cp "$CURRENT_PATH" "$INSTALL_PATH" || {
        echo "Error: couldn't install. Save this script to a file and run it from there." >&2
        exit 1
    }
fi
chmod 755 "$INSTALL_PATH"

# Ensure cron daemon is active across distros (Debian/Ubuntu, RHEL/Fedora, Arch, Alpine)
ensure_cron_running() {
    if command -v systemctl >/dev/null 2>&1; then
        for svc in cron crond cronie; do
            if systemctl cat "${svc}.service" >/dev/null 2>&1; then
                systemctl enable --now "$svc" >/dev/null 2>&1
                break
            fi
        done
    elif command -v rc-service >/dev/null 2>&1; then
        rc-update add crond default >/dev/null 2>&1
        rc-service crond start >/dev/null 2>&1
    elif command -v service >/dev/null 2>&1; then
        service cron start >/dev/null 2>&1 || service crond start >/dev/null 2>&1
    fi
}

if command -v crontab >/dev/null 2>&1; then
    ensure_cron_running
    if ! crontab -l 2>/dev/null | grep -Fq "$INSTALL_PATH"; then
        printf "\033[32mScheduled task not found. Installing cron job to run every 3 minutes...\033[0m\n"
        (crontab -l 2>/dev/null; echo "*/3 * * * * $INSTALL_PATH >/dev/null 2>&1") | crontab -
        printf "\033[32mInstallation complete. Installed permanently at %s\033[0m\n" "$INSTALL_PATH"
    fi
elif [ -d /etc/cron.d ]; then
    ensure_cron_running
    if [ ! -f /etc/cron.d/ccdc_disk_monitor ]; then
        printf "*/3 * * * * root %s >/dev/null 2>&1\n" "$INSTALL_PATH" > /etc/cron.d/ccdc_disk_monitor
        chmod 644 /etc/cron.d/ccdc_disk_monitor
        printf "\033[32mInstalled via /etc/cron.d/ccdc_disk_monitor (crontab binary missing).\033[0m\n"
    fi
else
    printf "\033[33mWarning: No cron implementation found! Install cronie/cron for scheduled persistence.\033[0m\n" >&2
fi

# terminal broacast
broadcast_alert() {
    msg="$1"
    host=$(hostname 2>/dev/null || uname -n)
    now=$(date '+%Y-%m-%d %H:%M:%S')
    banner=$(printf "\n\007Broadcast message from CCDC_Disk_Monitor@%s (%s):\n\n%s\n\n" "$host" "$now" "$msg")

    sent_pts=0
    has_timeout=0
    if command -v timeout >/dev/null 2>&1; then
        has_timeout=1
    fi

    for pts in /dev/pts/[0-9]* /dev/tty[1-9]; do
        if [ -c "$pts" ] && [ -w "$pts" ]; then
            if [ "$has_timeout" -eq 1 ]; then
                timeout 2 sh -c 'printf "%s" "$1" > "$2"' _ "$banner" "$pts" 2>/dev/null &
            else
                printf "%s" "$banner" > "$pts" 2>/dev/null &
            fi
            sent_pts=1
        fi
    done
    wait

    # Fallback to wall
    if [ "$sent_pts" -eq 0 ] && command -v wall >/dev/null 2>&1; then
        printf "%s\n" "$msg" | wall 2>/dev/null
    fi
}

# Remember which alerts were already sent so each drive only alerts when its level changes
STATE_FILE="/var/lib/ccdc_disk_monitor.state"
NEW_STATE="${STATE_FILE}.new"
: > "$NEW_STATE"

# 2. Disk Monitoring Logic (df -PT)
df -PT 2>/dev/null | awk 'NR > 1 {
    fs   = $1
    type = $2
    pct  = $6
    sub(/%/, "", pct)

    # Reconstruct mount point safely even if path contains spaces (fields 7..NF)
    mnt = ""
    for (i = 7; i <= NF; i++) {
        mnt = (mnt == "" ? $i : mnt " " $i)
    }

 
    if (type ~ /^(tmpfs|devtmpfs|squashfs|iso9660|udf|overlay|aufs|proc|sysfs|cgroup.*|devpts|mqueue|hugetlbfs|debugfs|tracefs|securityfs|pstore|efivarfs|bpf|fuse\.snapfuse|nsfs|ramfs|autofs)$/) next
    if (fs ~ /^\/dev\/(loop|sr|fd|ram)/) next
    if (pct !~ /^[0-9]+$/) next

    print pct "|" mnt
}' | while IFS='|' read -r percentUsed mountPoint; do

    alertMessage=""
    syslogLevel=""

    if [ "$percentUsed" -ge 90 ]; then
        alertMessage="CRITICAL: Drive $mountPoint is currently at ${percentUsed}% used capacity! This is above the 90% threshold! Immediate action is required to free up space."
        # Use crit instead of emerg so rsyslog omusrmsg does not double-wall the terminal
        syslogLevel="crit"
    elif [ "$percentUsed" -ge 80 ]; then
        alertMessage="WARNING: Drive $mountPoint is currently at ${percentUsed}% used capacity. This is above the 80% threshold! Please consider freeing up space soon."
        syslogLevel="warning"
    elif [ "$percentUsed" -ge 50 ]; then
        alertMessage="NOTICE: Drive $mountPoint is currently at ${percentUsed}% used capacity. This is above the 50% threshold!"
        syslogLevel="info"
    fi

    [ -n "$alertMessage" ] && printf '%s\n' "$syslogLevel|$mountPoint" >> "$NEW_STATE"

    if [ -n "$alertMessage" ] && ! grep -Fxq "$syslogLevel|$mountPoint" "$STATE_FILE" 2>/dev/null; then
        if command -v logger >/dev/null 2>&1; then
            logger -t "CCDC_Disk_Monitor" -p "user.$syslogLevel" "$alertMessage"
        fi
        broadcast_alert "$alertMessage"
    fi
done
mv -f "$NEW_STATE" "$STATE_FILE"

# 3.  Testing Instructions
if [ -t 1 ]; then
    printf "\n\033[36m=======================================================================\033[0m\n"
    printf "\033[36m                  DISK MONITOR TESTING INSTRUCTIONS                    \033[0m\n"
    printf "\033[36m=======================================================================\033[0m\n"
    printf "To test thresholds, fill disk space with a dummy file (ext4/xfs/btrfs):\n"
    printf "  \033[33msudo fallocate -l 10G /dummy.img\033[0m\n"
    printf "  *(Fallback for ZFS/Alpine/older FS: \033[33msudo dd if=/dev/zero of=/dummy.img bs=1M count=10240 status=progress\033[0m)\n\n"
    printf "  *(Alerts only fire when the level changes. To repeat one: \033[33msudo rm -f %s\033[0m)\n" "$STATE_FILE"
    printf "Run this script again to trigger the alert, then reclaim space:\n"
    printf "  \033[33msudo rm -f /dummy.img\033[0m\n\n"
    printf "Capture screenshot evidence of the log alert for the inject:\n"
    printf "  * systemd/journald (Debian 12+, Fedora, Arch, Ubuntu, RHEL):\n"
    printf "    \033[33msudo journalctl -t CCDC_Disk_Monitor --no-pager\033[0m\n"
    printf "  * Traditional syslog (Ubuntu/Debian or RHEL/Rocky/Alpine):\n"
    printf "    \033[33msudo grep \"CCDC_Disk_Monitor\" /var/log/syslog /var/log/messages 2>/dev/null\033[0m\n\n"
    printf "Capture screenshot evidence of the CronJob:\n"
    printf "  \033[33msudo crontab -l\033[0m\n"
    printf "\033[36m=======================================================================\033[0m\n\n"
fi
