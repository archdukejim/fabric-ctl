import os
import shutil
import subprocess

from fabriclib.common.errors import ValidationError
from fabriclib.common.one_off_labels import one_off_labels
from fabriclib.common.service_user import service_user


def test_nginx_config(v, base, apps_dir):
    """Purpose: have nginx itself test the whole configuration with a set of proxied apps' files (manual 1.8.10.10
             step 3, 1.8.10.17): fabric's nginx.conf, its conf.d and certificates as installed, and apps_dir in place
             of apps.d, so a set nginx would refuse is never put in front of it.
    Inputs:  v — the settings (image_nginx, service_users.nginx); base — the deploy base (/opt); apps_dir — the folder
             of apps' files to test.
    Returns: True when nginx accepted it; None when it could not be tested (no Docker, or the image is not there yet: a
             first install, whose start then tests it, 1.8.10.11).
    Fails:   ValidationError with nginx's own message when it refuses (a file named in apps_dir, where it is, not where
             nginx tested it); subprocess.TimeoutExpired (60 s).
    Feeds:   proxy/apply_apps, proxy/prestart_apps.
    Notes:   a throwaway container of the same pinned image, as Kea's check (dhcp/check_kea_config): no network, no
             capabilities, a read-only root, nginx's own user, outside nginx's Compose project (1.2.4.6). Its folders
             are mounted read-only from the deploy base, never from /tmp (fabric-agent's PrivateTmp hides those from
             Docker)."""
    image = str(v.get("image_nginx") or "")
    if not image or not shutil.which("docker") or subprocess.run(
            ["docker", "image", "inspect", image], capture_output=True).returncode != 0:
        return None
    uid, gid = service_user(v, "nginx")
    cfg = os.path.join(base, "nginx", "config")
    mounts = [(os.path.join(cfg, "nginx.conf"), "/etc/nginx/nginx.conf"),
              (os.path.join(cfg, "conf.d"), "/etc/nginx/conf.d"),
              (os.path.join(base, "nginx", "certs"), "/etc/nginx/certs"), (apps_dir, "/etc/nginx/apps.d")]
    args = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--read-only",
            "--security-opt", "no-new-privileges:true", "--user", f"{uid}:{gid}", *one_off_labels()]
    for tmp in ("/tmp", "/var/cache/nginx", "/var/run", "/var/log/nginx"):
        args += ["--tmpfs", f"{tmp}:uid={uid},gid={gid}"]
    for src, dest in mounts:
        args += ["-v", f"{src}:{dest}:ro"]
    res = subprocess.run([*args, image, "nginx", "-t"], capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        lines = [x for x in (res.stdout + res.stderr).splitlines() if "[emerg]" in x or "[crit]" in x or "failed" in x]
        said = " | ".join(lines[-3:]) or res.stderr[-400:]
        # the set is tested mounted at apps.d: name the folder it really is in (apps.good, apps.next)
        said = said.replace("/etc/nginx/apps.d/", apps_dir.rstrip("/") + "/")
        raise ValidationError("nginx refused the apps' configuration: " + said)
    return True
