#!/usr/bin/env python3
"""fabric's sign-in page (manual 1.6.3.21): the names it takes off a typed name, the theme rendered from the real
templates, and its installation. The script itself runs in a real browser against a real Keycloak in
tests/keycloak/run.py.

    python3 tests/keycloak/signin_theme_test.py
"""
import json
import os
import re
import shutil
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.common.jinja_env import jinja_env  # noqa: E402
import fabriclib.deploy.install_keycloak_theme as m_install  # noqa: E402
from fabriclib.keycloak.render_signin_theme import THEME, render_signin_theme  # noqa: E402
from fabriclib.keycloak.signin_page_suffixes import signin_page_suffixes  # noqa: E402

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    FAILED += not ok
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:400]}"))


V = {"ad_domain": "ad.lan.test", "ad_signin_suffix": "People.Test", "ad_signin_suffixes_extra": ["old.test"]}
check("positive: the suffix, the extras, then the AD domain, in lower case",
      signin_page_suffixes(V) == ["people.test", "old.test", "ad.lan.test"], signin_page_suffixes(V))
check("positive: a name listed twice is taken once",
      signin_page_suffixes({**V, "ad_signin_suffixes_extra": ["PEOPLE.test", "ad.lan.test"]})
      == ["people.test", "ad.lan.test"])
check("negative: no suffix set: the AD domain's own form only", signin_page_suffixes({"ad_domain": "ad.lan.test"})
      == ["ad.lan.test"])
check("negative: nothing set, or extras that are no list: none", signin_page_suffixes({}) == []
      and signin_page_suffixes({"ad_signin_suffixes_extra": "old.test"}) == [])

env = jinja_env(os.path.join(REPO, "templates"))
out = tempfile.mkdtemp(prefix="signin-theme-")
try:
    theme = os.path.join(out, "keycloak", "themes", THEME, "login")

    def rendered(v):
        version = render_signin_theme(env, out, v)
        with open(os.path.join(theme, "resources", "js", "long-name.js")) as f:
            script = f.read()
        with open(os.path.join(theme, "theme.properties")) as f:
            return version, script, f.read()

    version, script, props = rendered(V)
    listed = re.search(r"var suffixes = (\[.*\]);", script)
    check("positive: the script holds the names as a list", listed
          and json.loads(listed.group(1)) == ["people.test", "old.test", "ad.lan.test"], script[:400])
    check("positive: the theme is Keycloak's own page with this one script, named with its content's hash",
          "parent=keycloak.v2\n" in props and f"scripts=js/long-name.js?v={version}\n" in props
          and re.fullmatch(r"[0-9a-f]{12}", version), props)
    css = re.search(r"^styles=css/styles\.css css/theme\.css\?v=([0-9a-f]{12}) css/signin\.css\?v=([0-9a-f]{12})$", props, re.M)
    with open(os.path.join(REPO, "static", "setup-site", "theme.css"), encoding="utf-8") as f:
        colours = f.read()
    with open(os.path.join(theme, "resources", "css", "theme.css"), encoding="utf-8") as f:
        check("positive: the page takes Keycloak's own look, then the site's colours, then fabric's look, and the "
              "colours are the other pages' own file", css and f.read() == colours, props)
    with open(os.path.join(theme, "resources", "css", "signin.css"), encoding="utf-8") as f:
        look = f.read()
    check("positive: the site's theme reaches the page without Keycloak's restart: the colours and the tab's symbol are "
          "the web server's", re.sub(r"/\*.*?\*/", "", look, flags=re.S).lstrip().startswith(
              '@import url("/shared/theme.css");')
          and "favicons.symbol=../../../../shared/favicon.svg\n" in props, props)
    used = set(re.findall(r"var\((--(?!pf-)[a-z0-9-]+)\)", look))
    check("negative: the look names no colour the theme lacks, and sets none but the scanned code's white",
          used and used <= set(re.findall(r"(--[a-z0-9-]+):", colours))
          and set(re.findall(r"#[0-9a-f]{6}\b", look)) == {"#ffffff"}, used)
    check("positive: rendered again, nothing differs", rendered(V) == (version, script, props))
    again = rendered({**V, "ad_signin_suffix": "new.test"})
    check("positive: a changed suffix is a changed script and a changed address (no browser runs the old list)",
          again[0] != version and '"new.test"' in again[1] and f"?v={again[0]}" in again[2], again[0])
    empty = rendered({})
    check("negative: nothing set: the list is empty, so every name is sent as typed",
          "var suffixes = [];" in empty[1], empty[1][:300])

    class Broken:
        def get_template(self, name):
            raise KeyError("no such template")

    try:
        render_signin_theme(Broken(), out, V)
        refusal = ""
    except ValidationError as e:
        refusal = str(e)
    check("negative: a template that does not render is refused, naming it",
          "keycloak/theme/long-name.js.j2" in refusal, refusal)

    # installed where the container reads it: root's files, Keycloak's group; a change says Keycloak must restart
    rendered(V)
    base = os.path.join(out, "base")
    owners = []
    real_chown, real_user = os.chown, m_install.service_user
    os.chown = lambda path, uid, gid: owners.append((uid, gid))
    m_install.service_user = lambda v, name: (1001, 1002)
    try:
        paths = {"render": out, "base": base}
        first = m_install.install_keycloak_theme(paths, V)
        second = m_install.install_keycloak_theme(paths, V)
        rendered({**V, "ad_signin_suffix": "new.test"})
        third = m_install.install_keycloak_theme(paths, V)
    finally:
        os.chown, m_install.service_user = real_chown, real_user
    installed = os.path.join(base, "keycloak", "themes", THEME, "login")
    check("positive: installed under <base>/keycloak/themes/fabric, as root's with Keycloak's group",
          first is True and os.path.isfile(os.path.join(installed, "theme.properties"))
          and os.path.isfile(os.path.join(installed, "resources", "js", "long-name.js"))
          and set(owners) == {(0, 1002)}, (first, set(owners)))
    check("negative: installed again unchanged: no restart asked", second is False)
    check("positive: a changed suffix asks for Keycloak's restart", third is True)
finally:
    shutil.rmtree(out, ignore_errors=True)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
