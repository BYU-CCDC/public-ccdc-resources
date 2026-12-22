#!/bin/bash
# integrity-plugin.sh
# auditd plugin: when a monitored audit event completes,
# diff each file named in that event against its baseline copy and
# append the diff (plus who made the change) to the alert log.
#
# Install to: /usr/local/sbin/integrity-plugin.sh
# Baselines: $CLEAN + <real path>, e.g. /root/clean/etc/ssh/sshd_config

CLEAN=/root/clean
LOG=/var/log/integrity-alerts.jsonl

# State is tracked per audit event serial number so that interleaved
# events can't contaminate each other.
#   paths[serial] = file paths seen in that event
#   cwd[serial]   = working directory for relative PATH names
#   hit[serial]   = 1 if the event carried a recognized file-change key
#   who[serial]   = the SYSCALL line (auid, uid, exe, comm, ...)
#   event_key[serial] = recognized audit key for the event
#   last[file]    = hash of the last diff logged for that file (dedupe)
declare -A paths cwd hit who event_key last

while read -r line; do
  # Extract the event serial from msg=audit(timestamp:SERIAL)
  s=${line#*msg=audit(}
  s=${s%%)*}
  s=${s##*:}

  case "$line" in
    type=PATH*)
      # PATH names can be relative; resolve them later using this event's CWD.
      p=${line#*name=}
      case "$p" in
        \"*) p=${p#\"}; p=${p%%\"*} ;;
        *)   p=${p%%[[:space:]]*} ;;
      esac
      [ -n "$p" ] && paths[$s]="${paths[$s]} $p" ;;

    type=CWD*)
      c=${line#*cwd=}
      case "$c" in
        \"*) c=${c#\"}; c=${c%%\"*} ;;
        *)   c=${c%%[[:space:]]*} ;;
      esac
      cwd[$s]=$c ;;

    type=SYSCALL*)
      case "$line" in
        *key=\"integrity\"*) event_key[$s]=integrity ;;
        *key=\"CCDC_modify_ssh_config\"*) event_key[$s]=CCDC_modify_ssh_config ;;
        *key=\"CCDC_modify_ssh_user\"*) event_key[$s]=CCDC_modify_ssh_user ;;
        *key=\"CCDC_modify_bashrc_user\"*) event_key[$s]=CCDC_modify_bashrc_user ;;
        *key=\"modprobe\"*) event_key[$s]=modprobe ;;
      esac
      if [ -n "${event_key[$s]}" ]; then
        hit[$s]=1
        who[$s]=$line
      fi ;;

    type=EOE*)
      # End of event: everything for this serial has arrived.
      if [ "${hit[$s]}" = 1 ]; then
        for f in ${paths[$s]}; do
          # Resolve relative audit PATH names against the event's CWD.
          if [[ "$f" != /* ]]; then
            if [ -z "${cwd[$s]}" ]; then
              continue
            fi
            f="${cwd[$s]%/}/$f"
          fi

          # Only diff paths that have a baseline file.
          if [ -f "$CLEAN$f" ]; then
            d=$(diff -u "$CLEAN$f" "$f" 2>&1)
            if [ -z "$d" ]; then
              # File matches baseline again: forget its last hash.
              unset "last[$f]"
            else
              h=$(echo "$d" | sha256sum)
              # Log only if this diff differs from the last one logged.
              if [ "${last[$f]}" != "$h" ]; then
                last[$f]=$h
                syscall=${who[$s]}
                ts=${syscall#*msg=audit(}
                ts=${ts%%):*}
                auid=$(sed -n 's/.*[[:space:]]auid=\([^[:space:]]*\).*/\1/p' <<< "$syscall")
                uid=$(sed -n 's/.*[[:space:]]uid=\([^[:space:]]*\).*/\1/p' <<< "$syscall")
                pid=$(sed -n 's/.*[[:space:]]pid=\([^[:space:]]*\).*/\1/p' <<< "$syscall")
                ppid=$(sed -n 's/.*[[:space:]]ppid=\([^[:space:]]*\).*/\1/p' <<< "$syscall")
                comm=$(sed -n 's/.*[[:space:]]comm=\"\([^\"]*\)\".*/\1/p' <<< "$syscall")
                exe=$(sed -n 's/.*[[:space:]]exe=\"\([^\"]*\)\".*/\1/p' <<< "$syscall")
                actor_id=$auid
                if [ -z "$actor_id" ] || [ "$actor_id" = 4294967295 ] || [ "$actor_id" = unset ]; then
                  actor_id=$uid
                fi
                user=$(getent passwd "$actor_id" | cut -d: -f1)
                [ -n "$user" ] || user=$actor_id

                printf '%s' "$d" | /usr/bin/python3 -c 'import json,sys; a=sys.argv[1:]; diff=sys.stdin.read().rstrip("\n"); print(json.dumps({"event":"file_integrity_change","timestamp":a[0],"file":a[1],"audit_key":a[2],"user":a[3],"auid":a[4],"uid":a[5],"pid":a[6],"ppid":a[7],"process":a[8],"exe":a[9],"diff":diff}, separators=(",",":")))' \
                  "$ts" "$f" "${event_key[$s]}" "$user" "$auid" "$uid" "$pid" "$ppid" "$comm" "$exe" >> "$LOG"
              fi
            fi
          fi
        done
      fi
      unset "paths[$s]" "cwd[$s]" "hit[$s]" "who[$s]" "event_key[$s]" ;;
  esac
done
