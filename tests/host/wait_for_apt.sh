#!/bin/bash
# -----------------------------------------------------------------------
# Sourced by upgrade.sh and run.sh: a fresh Ubuntu's own apt upgrades, run and finished before a test starts.
# In the middle of a test they upgrade systemd and libraries: systemd re-executes and sshd restarts. 0.8.0's setup did
# not survive that ("D-Bus connection terminated while waiting for jobs", lab VM ub26-1, 2026-12-18); 0.10.0 and later
# do (2.1.2.28), but the upgrade test installs and sets up the old release first. Once apt's two services have run, its
# timers find the day's work done.
#
#   . wait_for_apt.sh; wait_for_apt   (reads TARGET and KEY)
#   APT_WAIT_MAX: seconds before it gives up (1800); APT_WAIT_POLL: seconds between looks (10)
# Tested without a host by wait_for_apt_test.sh.
# -----------------------------------------------------------------------

# Purpose: start the host's daily apt services now, and wait until both are done.
# Returns: 0 once they are done; 1, saying why, when they cannot be started or are not done in APT_WAIT_MAX seconds.
wait_for_apt() {
    local max="${APT_WAIT_MAX:-1800}" poll="${APT_WAIT_POLL:-10}" start=$SECONDS try started="" done_check
    # short-lived connections: sshd restarts while apt works, so a look that fails is simply taken again
    local ssh=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -i "$KEY" "$TARGET")
    echo "--- wait for the host's own apt upgrades to finish"
    for try in 1 2 3 4 5 6; do
        # --no-block: a start that waits dies when systemd re-executes
        if "${ssh[@]}" "sudo systemctl start --no-block apt-daily.service apt-daily-upgrade.service"; then
            started=yes; break
        fi
        [ "$try" = 6 ] || sleep "$poll"
    done
    if [ -z "$started" ]; then echo "apt-daily and apt-daily-upgrade could not be started on $TARGET" >&2; return 1; fi
    # Done only on positive evidence; a systemctl that cannot answer (systemd re-executing) is "not yet".
    # - The units are oneshot: "activating" while they work, never "active", so both must say inactive or failed.
    # - apt-daily-upgrade waits its turn behind apt-daily as a queued job, and is "inactive" meanwhile.
    # - [/]: without it, pgrep -f finds the shell that runs it, whose command line holds the pattern.
    # shellcheck disable=SC2016  # expanded on the host
    done_check='
        states=$(systemctl is-active apt-daily.service apt-daily-upgrade.service)
        [ "$(printf "%s\n" "$states" | grep -cxE "inactive|failed")" = 2 ] || exit 1
        jobs=$(systemctl list-jobs --no-legend --full) || exit 1
        case "$jobs" in *apt-daily*) exit 1 ;; esac
        pgrep -f "[/]usr/bin/unattended-upgrade" >/dev/null
        [ $? = 1 ]'
    until "${ssh[@]}" "$done_check"; do
        if [ $((SECONDS - start)) -ge "$max" ]; then
            echo "the host's own apt upgrades were not done after $max s: journalctl -u apt-daily-upgrade on $TARGET" >&2
            return 1
        fi
        sleep "$poll"
    done
    echo "    done after $((SECONDS - start)) s"
}
