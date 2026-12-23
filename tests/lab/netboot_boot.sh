#!/bin/bash
# The netboot boot test (manual 3.1.5, the netboot boot; design 1.10.4.49, point 4), from Git Bash on gaming-23:
# the build VM serves fabric's netboot preset with a real Kea and a stand-in boot server, and two machines with no
# system (scripts/lab/netboot_vms.ps1) boot from it. Needs the build VM running and the branch pushed.
#   tests/lab/netboot_boot.sh [branch]          (default: this checkout's branch)
set -u
BRANCH=${1:-$(git -C "$(dirname "$0")" rev-parse --abbrev-ref HEAD)}
VMS="g23-vm-pxe-g1 g23-vm-pxe-g2"
D=/tmp/fabric-netboot-src
S=(ssh -i "$HOME/.ssh/g23_lab" -o "UserKnownHostsFile=$HOME/fabric-lab/known_hosts" -o BatchMode=yes -o ConnectTimeout=15 labadmin@10.88.0.5)
ps() { powershell.exe -NoProfile -Command "$1"; }
# the machines are stopped however this ends: they have no system and nothing to save
stop_vms() { for v in $VMS; do ps "Stop-VM -Name $v -TurnOff -Force -ErrorAction SilentlyContinue" >/dev/null 2>&1; done; }
trap stop_vms EXIT
stop_vms
"${S[@]}" "sudo -n rm -rf $D && git clone -q --depth 1 -b '$BRANCH' https://github.com/archdukejim/fabric-ctl.git $D && git -C $D log --oneline -1" \
    || { echo "the build VM could not clone $BRANCH"; exit 1; }
"${S[@]}" "cd $D && sudo -n python3 -B tests/lab/netboot_boot.py --wait ${WAIT:-600}" &
run=$!
for _ in $(seq 1 120); do
    "${S[@]}" "test -e /tmp/fabric-netboot-boot/ready" 2>/dev/null && break
    kill -0 $run 2>/dev/null || break
    sleep 5
done
if kill -0 $run 2>/dev/null; then
    for v in $VMS; do ps "Start-VM -Name $v" && echo "started $v"; done
fi
wait $run; status=$?
"${S[@]}" "sudo -n rm -rf $D"      # root wrote into it (the image build)
exit $status
