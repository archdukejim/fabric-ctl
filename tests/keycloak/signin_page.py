"""fabric's sign-in page in a real browser (manual 1.6.3.21; global Rule 9: a UI change is checked in the running
app): the theme rendered from the real templates and mounted into the suite's Keycloak, then headless Chromium in the
test browser image (decision 2.1.8.15) signs a person in by each form of their name (signin_probe.py). Part of
tests/keycloak/run.py, which hands it its Keycloak.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
import test_run as testrun  # noqa: E402
from fabriclib.common.jinja_env import jinja_env  # noqa: E402
from fabriclib.keycloak.render_signin_theme import THEME, render_signin_theme  # noqa: E402

IMAGE, NAME = "fabric/webui-browser:" + testrun.name("kc"), testrun.name("ckc")
SUFFIX, EXTRA = "people.test", "old-people.test"


def render_theme(out, v):
    """The theme as deploy renders it, for a site whose people's suffix is SUFFIX and that also accepts EXTRA.
    Returns the folder Keycloak's container mounts at /opt/keycloak/themes/fabric."""
    render_signin_theme(jinja_env(os.path.join(REPO, "templates")), out,
                        {**v, "ad_signin_suffix": SUFFIX, "ad_signin_suffixes_extra": [EXTRA]})
    return os.path.join(out, "keycloak", "themes", THEME)


def check_long_names(check, net, resolve, url, person, password, ad_domain, work):
    """Sign `person` in by every form of their name, and by names the page must leave alone.
    check — the suite's; net — its Docker network; resolve — {Keycloak's name: its address and port}; url — a
    sign-in's address; work — a folder of this run's (the scenario and the password's file go there)."""
    debian = subprocess.run([sys.executable, os.path.join(REPO, "tests", "image_ref.py"), "debian"],
                            capture_output=True, text=True, check=True).stdout.strip()
    recipe = (f"FROM {debian}\nRUN apt-get update && apt-get install -y --no-install-recommends chromium python3 "
              "fonts-dejavu-core && rm -rf /var/lib/apt/lists/*\nRUN useradd -m probe\nUSER probe\n")
    build = subprocess.run(["docker", "build", "-q", "-t", IMAGE, "-"], input=recipe, text=True, capture_output=True)
    check("the test browser image builds (pinned Debian, Debian's chromium)", build.returncode == 0,
          build.stderr[-800:])
    if build.returncode:
        return
    taken = {person: person, f"{person}@{SUFFIX}": person, f"{person.title()}@{SUFFIX.upper()}": person.title(),
             f"{person}@{EXTRA}": person, f"{person}@{ad_domain}": person}
    left = [f"{person}@elsewhere.example", f"{person}@test.lan.j-j.family", f"{person}@x@{SUFFIX}"]
    os.makedirs(work)
    with open(os.path.join(work, "password"), "w") as f:
        f.write(password)
    with open(os.path.join(work, "scenario.json"), "w") as f:
        json.dump({"url": url, "resolve": resolve, "names": [*taken, *left], "password_file": "/out/password"}, f)
    os.chmod(work, 0o755)
    for name in ("password", "scenario.json"):
        os.chmod(os.path.join(work, name), 0o644)          # the image's own user reads them
    try:
        run = subprocess.run(["docker", "run", "--rm", "--name", NAME, *testrun.labels(), "--network", net,
                              "--memory", "1g", "--shm-size", "256m", "--cap-drop", "ALL",
                              "--security-opt", "no-new-privileges:true", "-v", f"{HERE}:/probe:ro",
                              "-v", f"{os.path.join(REPO, 'tests', 'setup', 'site')}:/site:ro", "-v", f"{work}:/out:ro",
                              IMAGE, "python3", "/probe/signin_probe.py", "/out/scenario.json"],
                             capture_output=True, text=True, timeout=900)
    finally:
        testrun.remove("container", NAME)
        subprocess.run(["docker", "rmi", IMAGE], capture_output=True)
    rows = {r.get("typed"): r for r in (json.loads(ln) for ln in run.stdout.splitlines() if ln.startswith("{"))}
    detail = (rows, run.stderr[-600:])
    check("the sign-in page is Keycloak's own with fabric's one script, named with its content's hash",
          len(rows) == len(taken) + len(left)
          and all(f"/login/{THEME}/js/long-name.js?v=" in (r.get("script") or "") for r in rows.values()), detail)
    for typed, sent in taken.items():
        row = rows.get(typed) or {}
        how = ("the short name" if typed == person else "the long name in other case" if typed != typed.lower()
               else "the long name of an extra suffix" if EXTRA in typed
               else "the AD domain's own form" if typed.endswith("@" + ad_domain) else "the long name")
        check(f"positive: signing in by {how} ({typed}): the page sends {sent}, and the person is signed in",
              row.get("sent") == sent and row.get("outcome") == "signed in", row)
    for typed, why in zip(left, ("another suffix", "their e-mail address (e-mail sign-in is off)",
                                 "a name with two @")):
        row = rows.get(typed) or {}
        check(f"negative: {why} ({typed}) is sent as typed, and Keycloak refuses it",
              row.get("sent") == typed and str(row.get("outcome", "")).startswith("refused"), row)
