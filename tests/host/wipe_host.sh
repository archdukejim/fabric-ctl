#!/bin/bash
# -----------------------------------------------------------------------
# Sourced by upgrade.sh: remove fabric and its data from the test host, whatever release is on it, with no backup.
# Not `apt purge` alone: since 0.10.1 it leaves fabric running unless a backup schedule's public key is set (1.3.7.13),
# and an older release then set up over it fails for the wrong reason (2.3.1.59).
#
#   . wipe_host.sh; wipe_host   (needs the caller's R, which runs a command as root on the host)
# Tested without a host by wipe_host_test.sh.
# -----------------------------------------------------------------------

# Purpose: uninstall fabric by the install's own command, purge the package, then look for what is left.
# Returns: 0 only when the host itself says nothing is left; 1 otherwise, naming what is there (or that it did not say).
wipe_host() {
    local wipe out
    # - the install's own copy of the command: it is there when only the package is gone, and is the release that runs
    # - --no-export: the one name every release from 0.8.0 takes (--no-backup came with 0.10.1)
    # shellcheck disable=SC2016  # expanded on the host
    wipe='
        cli=/opt/fabric/lib/fabriclib/cli.py; left=""
        [ ! -f "$cli" ] || python3 "$cli" uninstall --yes --no-export
        if dpkg-query -W fabricctl >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get purge -y -q fabricctl; fi
        rm -f /etc/apt/sources.list.d/fabric.list
        ! dpkg-query -W fabricctl >/dev/null 2>&1 || left="$left the package,"
        for path in /opt/fabric /etc/fabric/openbao /etc/systemd/system/fabric.target; do
            [ ! -e "$path" ] || left="$left $path,"
        done
        if command -v docker >/dev/null; then
            if names=$(docker ps -a --format "{{.Names}}"); then
                for name in bind9 bind9-resolver step-ca samba keycloak postgres nginx openbao fabric-web; do
                    ! printf "%s\n" "$names" | grep -qx -- "$name" || left="$left container $name,"
                done
            else left="$left perhaps containers (docker does not answer),"; fi
        fi
        if [ -z "$left" ]; then echo "wiped: nothing of fabric is left"; else echo "still there:${left%,}"; fi'
    out=$(R "$wipe" 2>&1)
    printf '%s\n' "$out"
    [ "$(tail -n 1 <<<"$out")" = "wiped: nothing of fabric is left" ]
}
