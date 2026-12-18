import os

from fabriclib.proxy.copy_apps_set import copy_apps_set
from fabriclib.proxy.render_app_conf import render_app_conf


def write_app_files(jinja_env, apps, domain, folder, gate=True):
    """Purpose: write a set of proxied apps' files (manual 1.8.10.6): one <name>.conf per enabled app, nothing else, so
             a disabled or removed app has no file.
    Inputs:  jinja_env — fabric's template environment; apps — normalize_proxied_apps' list; domain — the site's
             domain; folder — where to write them (apps.next: the candidate, 1.8.10.10 step 2); gate — whether the
             sign-in gate is installed (without it an app that signs in is a placeholder: render_app_conf).
    Returns: {name: the file's text} of the apps written.
    Fails:   OSError from writing; jinja2 errors from render_app_conf.
    Feeds:   proxy/apply_apps."""
    texts = {a["name"]: render_app_conf(jinja_env, a, domain, gate) for a in apps if a.get("enabled", True)}
    os.makedirs(folder, mode=0o755, exist_ok=True)
    copy_apps_set(None, folder)
    for name, text in texts.items():
        path = os.path.join(folder, f"{name}.conf")
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o644)
    return texts
