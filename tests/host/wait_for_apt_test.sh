#!/bin/bash
# -----------------------------------------------------------------------
# tests/host/wait_for_apt.sh without a host: `ssh` is a stand-in that runs the command here, against a stand-in
# systemctl and pgrep that play a fresh machine, one line of a scenario per look. Then upgrade.sh and run.sh
# themselves: with an apt that never finishes, both stop before they change the host. What a real Ubuntu answers is
# proven only by the host tests. Pure, in the consent suite.
#   bash tests/host/wait_for_apt_test.sh
# -----------------------------------------------------------------------
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
T=$(mktemp -d) || exit 1
trap 'rm -rf "${T:?}"' EXIT
export T
mkdir "$T/bin"
# the host: every command is logged; only the wait's own (systemctl) run, anything else answers nothing
cat > "$T/bin/ssh" <<'SH'
#!/bin/bash
cmd="${*: -1}"; printf '%s\n' "$cmd" >> "$T/ssh.log"
case "$cmd" in *"systemctl start --no-block apt-daily"*|*"systemctl is-active apt-daily"*) ;; *) exit 0 ;; esac
[ "$(cat "$T/reachable")" = yes ] || exit 255
exec bash -c "$cmd"
SH
printf '#!/bin/bash\nexit 0\n' > "$T/bin/scp"
printf '#!/bin/bash\nexec "$@"\n' > "$T/bin/sudo"
# one look: "<apt-daily> <apt-daily-upgrade> <queued job or -> <another process's command line or ->"; the last stays
cat > "$T/bin/systemctl" <<'SH'
#!/bin/bash
case "$1" in
    start) echo "$*" >> "$T/start.log"; exit "$(cat "$T/start.rc")" ;;
    is-active)
        [ "$(wc -l < "$T/looks")" -gt 1 ] && [ -s "$T/look.log" ] && sed -i 1d "$T/looks"
        echo look >> "$T/look.log"
        read -r a b _ < "$T/looks"
        [ "$a" = bus-gone ] && { echo "Failed to connect to bus" >&2; exit 1; }
        printf '%s\n%s\n' "$a" "$b"; exit 3 ;;
    list-jobs)
        read -r _ _ job _ < "$T/looks"
        [ "$job" = - ] && echo "No jobs running." || echo "123 $job start waiting" ;;
esac
SH
# as the real pgrep -f: the pattern against the command line of the shell that runs it, and of the scenario's process
cat > "$T/bin/pgrep" <<'SH'
#!/bin/bash
read -r _ _ _ other < "$T/looks"
{ tr '\0' ' ' < "/proc/$PPID/cmdline"; echo; echo "$other"; } | grep -qE -- "$2"
SH
chmod +x "$T/bin/"*
export PATH="$T/bin:$PATH"
IDLE="inactive inactive - -"
play() {   # start's exit code, then one look per argument
    : > "$T/ssh.log"; : > "$T/look.log"; : > "$T/start.log"; echo yes > "$T/reachable"
    echo "$1" > "$T/start.rc"; shift; printf '%s\n' "$@" > "$T/looks"
}
run() {   # APT_WAIT_MAX -> output, then the exit code on the last line
    env TARGET=nobody@wait-test.invalid KEY=/nonexistent APT_WAIT_MAX="$1" APT_WAIT_POLL=0 \
        bash -c ". '$HERE/wait_for_apt.sh'; wait_for_apt" 2>&1
    echo "exit=$?"
}
looks() { wc -l < "$T/look.log" | tr -d ' '; }

play 0 "$IDLE"; out=$(run 60)
check "nothing running: done at the first look, pgrep not finding its own shell" \
    "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 1 ]"
check "…both services started, without waiting on systemd" \
    "grep -qx 'start --no-block apt-daily.service apt-daily-upgrade.service' '$T/start.log'"
play 0 "activating inactive - -" "$IDLE"; out=$(run 60)
check "apt-daily at work (a oneshot: activating) is waited for" "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 2 ]"
play 0 "inactive activating - -" "$IDLE"; out=$(run 60)
check "apt-daily-upgrade at work is waited for" "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 2 ]"
play 0 "inactive inactive apt-daily-upgrade.service -" "$IDLE"; out=$(run 60)
check "apt-daily-upgrade still queued is waited for" "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 2 ]"
play 0 "inactive inactive - /usr/bin/python3 /usr/bin/unattended-upgrade" "$IDLE"; out=$(run 60)
check "an unattended-upgrade outside the services is waited for" "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 2 ]"
play 0 "bus-gone - - -" "$IDLE"; out=$(run 60)
check "systemd re-executing (no answer) is not taken for done" "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 2 ]"
play 0 "inactive failed - /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal"; out=$(run 60)
check "a failed upgrade is over, and Ubuntu's always-running shutdown helper is not an upgrade" \
    "grep -q 'exit=0' <<<\"\$out\" && [ \$(looks) = 1 ]"
play 0 "inactive activating - -"; out=$(run 0)
check "an apt that never finishes: refused after APT_WAIT_MAX, saying so" \
    "grep -q 'exit=1' <<<\"\$out\" && grep -q 'were not done after 0 s' <<<\"\$out\""
play 1 "$IDLE"; out=$(run 60)
check "services that cannot be started: refused, never taken for done" \
    "grep -q 'exit=1' <<<\"\$out\" && grep -q 'could not be started' <<<\"\$out\" && [ \$(looks) = 0 ]"
play 0 "$IDLE"; echo no > "$T/reachable"; out=$(run 60)
check "a host that does not answer: refused" "grep -q 'exit=1' <<<\"\$out\" && grep -q 'could not be started' <<<\"\$out\""

for script in upgrade.sh run.sh; do
    play 0 "inactive activating - -"
    out=$(env TARGET=nobody@wait-test.invalid HOST_IP=192.0.2.1 LAN_CIDR=192.0.2.0/24 GATEWAY=192.0.2.254 \
        KEY=/nonexistent FROM=0.8.0 TO_SUITE=testing APT_SUITE=testing FABRIC_TEST_OUT="$T/out" \
        APT_WAIT_MAX=0 APT_WAIT_POLL=0 timeout 60 bash "$HERE/$script" 2>&1; echo "exit=$?")
    check "$script stops when apt never finishes, before it purges or installs anything" \
        "grep -q 'exit=1' <<<\"\$out\" && grep -q 'were not done' <<<\"\$out\" && [ \$(looks) -ge 1 ] \
         && ! grep -qE 'apt-get|fabricctl' '$T/ssh.log'"
done
echo; echo "$PASS passed, $FAIL failed"
exit $FAIL
