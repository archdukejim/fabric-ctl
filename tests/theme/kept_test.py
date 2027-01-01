#!/usr/bin/env python3
"""fabric's own database and the themes kept in it (manual 1.9.8.16, 1.8.6.16), with a real Postgres (the pinned image,
named as fabric runs it, its first admin the bootstrap role as on a fresh install): made twice, the second time changing
nothing; a step that fails; a newer release's database; another role refused; fabric-agent's own routes for a person,
another person, a Directory Administrator and the host; the files nginx serves; Postgres stopped; a dump restored, and
an older one; a carry-over's file; a person removed.

    sudo python3 tests/theme/kept_test.py      (needs Docker)
"""
import json
import os
import shutil
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
import test_run as testrun  # noqa: E402

LOCK = testrun.product_names_lock("theme kept").__enter__()      # postgres is the product's name (manual 3.1.2.6)
W = os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests") + "/themes"
import agent.theme_cache as cache_mod  # noqa: E402
import agent.theme_routes as routes  # noqa: E402
import fabriclib.carryover.carry_themes as carry_mod  # noqa: E402
from fabriclib.backup.restore_pending import read_restore_pending, write_restore_pending  # noqa: E402
from fabriclib.carryover.dump_themes import dump_themes  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.own_db.dump_own_db import dump_own_db  # noqa: E402
from fabriclib.own_db.ensure_own_db import ensure_own_db  # noqa: E402
from fabriclib.own_db.load_own_dump import PENDING  # noqa: E402
from fabriclib.own_db.run_own_psql import run_own_psql  # noqa: E402
from fabriclib.own_db.schema_steps import STEPS  # noqa: E402
from fabriclib.own_db.settle_own_db import settle_own_db  # noqa: E402
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402
from fabriclib.theme.change_theme import change_theme  # noqa: E402
from fabriclib.theme.forget_theme import forget_theme  # noqa: E402
from fabriclib.theme.new_theme import new_theme  # noqa: E402

CONFIG, SHARED = f"{W}/fabric/config", f"{W}/nginx/www/shared"
V = {"deploy_base_dir": W, "site_name": "lan", "install_keycloak": True}
ADMIN, HELPDESK = set(BUNDLES["admin"]), set(BUNDLES["fabric-helpdesk"])
AUDIT, FAILED = [], 0
cache_mod.load_vars = routes.load_vars = lambda: dict(V)
routes.write_audit = lambda actor, event, detail, source: AUDIT.append((actor, event, detail))


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def refused(fn, *args, **kw):
    """Why a call was refused, or "" when it was not."""
    try:
        fn(*args, **kw)
        return ""
    except ValidationError as exc:
        return str(exc)


def get(user, perms, *more):
    return routes.get_themes(["themes", *more], user, perms)


def post(user, perms, what, /, **data):
    return routes.post_themes(["themes", what], user or "root", data, user, perms)


def served(name):
    with open(os.path.join(SHARED, name)) as f:
        return f.read()


def start():
    testrun.remove("container", "postgres")
    image = subprocess.run([sys.executable, os.path.join(REPO, "tests", "image_ref.py"), "postgres"],
                           capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(["docker", "run", "-d", "--name", "postgres", *testrun.labels(), "-e", "POSTGRES_USER=keycloak", "-e",
                    "POSTGRES_DB=keycloak", "-e", "POSTGRES_PASSWORD=test-only-password", image], check=True,
                   capture_output=True)
    ready()


def ready():
    for _ in range(60):             # TCP: the image's first start answers on its socket before it is done
        if subprocess.run(["docker", "exec", "postgres", "pg_isready", "-h", "127.0.0.1", "-U", "keycloak"],
                          capture_output=True).returncode == 0:
            return
        time.sleep(1)
    raise SystemExit("postgres did not start")


try:
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(CONFIG)
    os.makedirs(SHARED)
    start()
    # ---- the database
    first = settle_own_db(V, CONFIG)
    check("a fresh install: the database made with its tables, no page touched",
          first == ["fabric's own database made"] and os.listdir(SHARED) == [], first)
    check("a second time: nothing to do", settle_own_db(V, CONFIG) == [] and ensure_own_db()["steps"] == [])
    why = refused(ensure_own_db, STEPS + ("CREATE TABLE half (a int); SELECT nonsense;",))
    check("negative: a step that fails says why, and leaves nothing of itself", "nonsense" in why
          and run_own_psql("SELECT max(step), to_regclass('half') FROM schema_step;").strip() == f"{len(STEPS)}|", why)
    check("...and the install goes on with the steps it has", ensure_own_db() == {"made": False, "steps": []})
    why = refused(ensure_own_db, STEPS[:-1])
    check("negative: a newer release's database is refused, saying what to do", "newer fabric" in why
          and "restore a backup" in why, why)
    run_own_psql("CREATE ROLE someone LOGIN;", as_admin=True, db="postgres")
    other = subprocess.run(["docker", "exec", "postgres", "psql", "-U", "someone", "-d", "fabric", "-c", "SELECT 1"],
                           capture_output=True, text=True)
    check("negative: another role of the same Postgres cannot open it", other.returncode != 0
          and "permission denied" in other.stderr, other.stderr)
    back = subprocess.run(["docker", "exec", "postgres", "psql", "-U", "fabric_own", "-d", "fabric", "-tAc",
                           "SELECT rolsuper OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname = current_user"],
                          capture_output=True, text=True)
    check("fabric's own role may make no role and no database", back.stdout.strip() == "f", back)

    # ---- the routes
    check("every theme route needs a sign-in; the site's permission is the admin bundle's alone",
          all(required_permission(m, r) == "session" for m, r in (("GET", ["themes"]), ("GET", ["themes", "shown"]),
                                                                  ("POST", ["themes", "draft"]), ("POST", ["themes", "save"])))
          and [b for b, p in BUNDLES.items() if "theme:site" in p] == ["admin"])
    seen = get("ann", HELPDESK)
    # covers: agent:get.themes +
    check("nothing saved: Sandstone for everyone, drawn from the console's own stylesheet", seen["mine"] is None
          and seen["site"] == new_theme("Sandstone") and seen["may_site"] is False and seen["problem"] == ""
          and get("ann", HELPDESK, "shown")["version"] == "", seen["problem"])
    # covers: agent:post.themes.draft +
    plum = post("ann", HELPDESK, "draft", theme=new_theme("Harbor"), mode="light", colours={"accent1": "#8a2a86"},
                name="Zoë's \"plum\" \\ it's |")["theme"]
    check("a draft: worked out, nothing kept", plum["light"]["button"] == "#8a2a86" and get("ann", HELPDESK)["mine"] is None)
    # covers: agent:post.themes.save +
    out = post("ann", HELPDESK, "save", **{"for": "mine", "theme": plum, "user": "bob", "actor": "bob"})
    check("a person's own: kept whole, a name with quotes, a backslash and a bar in it too", out == {"failing": 0}
          and get("Ann", HELPDESK)["mine"] == plum, get("ann", HELPDESK)["mine"])
    check("...for the signed-in person alone, whatever name the request holds", get("bob", HELPDESK)["mine"] is None
          and get("bob", HELPDESK, "shown")["version"] == "")
    # covers: agent:get.themes.shown +
    shown = get("ann", HELPDESK, "shown")
    check("...their console is drawn in it: its colours, a version, its icon", shown["version"] and shown["theme"] == plum
          and plum["light"]["symbol"] in shown["icon"], shown["version"])
    ember = new_theme("Ember")
    # covers: agent:post.themes.save -
    why = refused(post, "ann", HELPDESK, "save", **{"for": "site", "theme": ember})
    check("negative: the site's theme from someone who is not a Directory Administrator: refused, nothing changed",
          "Only Directory Administrators" in why and get("bob", HELPDESK)["site"] == new_theme("Sandstone")
          and os.listdir(SHARED) == [], why)
    post("dana", ADMIN, "save", **{"for": "site", "theme": ember})
    check("a Directory Administrator's: everyone without one of their own gets it", get("bob", HELPDESK)["site"] == ember
          and get("bob", HELPDESK, "shown")["theme"] == ember and get("ann", HELPDESK, "shown")["theme"] == plum
          and get("dana", ADMIN)["may_site"])
    check("...and so do the pages fabric serves, light and dark, with the tab's icon",
          f"--accent1:{ember['light']['accent1']};" in served("theme.css") and "prefers-color-scheme:dark" in served("theme.css")
          and ember["dark"]["symbol"] in served("favicon.svg") and os.path.exists(f"{CONFIG}/site-theme.json"))
    check("...both saves audited, the refused one not", [a[:2] for a in AUDIT] == [("ann", "THEME_MINE"), ("dana", "THEME_SITE")],
          AUDIT)
    bad = json.loads(json.dumps(plum))
    bad["light"]["bg"] = "#ffffff;}*{color:red"
    for what, data in (("a value that is not a colour", {"for": "mine", "theme": bad}), ("no theme", {"for": "site", "theme": None}),
                       ("a list for a theme", {"for": "mine", "theme": []}), ("nobody's", {"for": "bob", "theme": plum})):
        check(f"negative: {what}: refused, what was kept stays", refused(post, "ann", ADMIN, "save", **data)
              and get("ann", ADMIN)["mine"] == plum and get("ann", ADMIN)["site"] == ember)
    check("negative: the host itself has no theme of its own", "signed-in person" in refused(
        post, None, None, "save", **{"for": "mine", "theme": plum}))
    # covers: agent:post.themes.draft -
    for what, data in (("a palette that is not there", {"palette": "Army"}), ("a palette that is a list", {"palette": ["Ember"]}),
                       ("colours that are a list", {"theme": plum, "mode": "light", "colours": ["#000000"]}),
                       ("a pair that is a number", {"theme": plum, "mode": "light", "fix": 4}), ("no theme", {"mode": "light"})):
        check(f"negative: a draft with {what}: refused", refused(post, "ann", HELPDESK, "draft", **data))
    post("ann", HELPDESK, "save", **{"for": "mine", "theme": None})
    check("the site's again: the person's own is gone", get("ann", HELPDESK)["mine"] is None)
    post("ann", HELPDESK, "save", **{"for": "mine", "theme": plum})

    # ---- a dump, and what comes back from it
    dumps = f"{W}/dumps/signin"
    os.makedirs(dumps)
    dump = dump_own_db(dumps)
    themes_file = dump_themes(dumps)
    with open(themes_file) as f:
        held = json.load(f)
    check("a backup holds both, and the carry-over's file, root's alone", held == {"site": ember, "people": {"ann": plum}}
          and os.stat(themes_file).st_mode & 0o777 == os.stat(dump).st_mode & 0o777 == 0o600, held)
    start()                                                          # a new host: a Postgres with nothing in it
    for name in os.listdir(SHARED):
        os.remove(os.path.join(SHARED, name))
    os.remove(f"{CONFIG}/site-theme.json")
    shutil.copy(dump, f"{W}/again.pgdump")
    write_restore_pending(CONFIG, {PENDING: dump, "directory": "/kept"})
    said = settle_own_db(V, CONFIG)
    routes.THEMES.forget()
    check("restored on a new host: both themes back, the pages in the site's, the other dump still to load",
          get("ann", HELPDESK)["mine"] == plum and ember["light"]["bg"] in served("theme.css")
          and read_restore_pending(CONFIG) == {"directory": "/kept"} and len(said) == 3, said)
    post("dana", ADMIN, "save", **{"for": "site", "theme": new_theme("Graphite")})
    run_own_psql("CREATE TABLE later (a int);")                      # a table of a release after the dump's
    write_restore_pending(CONFIG, {PENDING: f"{W}/again.pgdump"})
    settle_own_db(V, CONFIG)
    routes.THEMES.forget()
    check("restored over a running install: as the dump has it, nothing later left beside it",
          get("ann", HELPDESK)["site"] == ember and run_own_psql("SELECT to_regclass('later');").strip() == ""
          and ember["light"]["bg"] in served("theme.css") and read_restore_pending(CONFIG) == {})
    with open(f"{W}/broken.pgdump", "wb") as f:
        f.write(b"PGDMP but not really")
    write_restore_pending(CONFIG, {PENDING: f"{W}/broken.pgdump"})
    why = refused(settle_own_db, V, CONFIG)
    check("negative: a dump that is none: said, and still to load", "could not be restored" in why
          and PENDING in read_restore_pending(CONFIG), why)
    write_restore_pending(CONFIG, {})
    run_own_psql("DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION fabric_own;", as_admin=True)
    settle_own_db(V, CONFIG)
    routes.THEMES.forget()
    check("no site theme kept: the pages go back to fabric's own colours", new_theme("Sandstone")["light"]["bg"]
          in served("theme.css") and not os.path.exists(f"{CONFIG}/site-theme.json"))

    # ---- a rebuild's carry-over
    carry_mod._read = lambda path, identity, scratch_root: {**held, "people": {**held["people"], "gone": plum, "odd": bad}}
    people = {"users": [{"uid": "Ann"}, {"uid": "odd"}]}
    plan = carry_mod.carry_themes(V, "", "", dry=True, people=lambda v: people)
    check("a carry-over's plan: the site's and ann's; who is not here and what is no theme left, saying why",
          plan["added"] == ["the site theme", "ann's console theme"] and [x[0] for x in plan["listed"]] ==
          ["gone's console theme", "odd's console theme"] and get("ann", HELPDESK)["mine"] is None, plan)
    did = carry_mod.carry_themes(V, "", "", people=lambda v: people)
    routes.THEMES.forget()
    check("...and done", did == plan and get("ann", HELPDESK)["mine"] == plum and get("ann", HELPDESK)["site"] == ember
          and ember["light"]["bg"] in served("theme.css"), did)
    again = carry_mod.carry_themes(V, "", "", people=lambda v: people)
    check("...a second time nothing: what is saved here is kept", again["added"] == [] and len(again["listed"]) == 4, again)

    # ---- without Postgres
    subprocess.run(["docker", "stop", "-t", "5", "postgres"], check=True, capture_output=True)
    check("Postgres stopped: what was read stays shown", get("ann", HELPDESK, "shown")["theme"] == plum)
    cold = cache_mod.ThemeCache()
    asked = time.monotonic()
    answer = [cold.get("ann") for _ in range(20)]
    # covers: agent:get.themes -
    check("negative: ...an agent just started says why, with the site's copy from the host, and does not ask for every page",
          answer[0]["problem"] and answer[0]["site"] == ember and answer[0]["mine"] is None
          and time.monotonic() - asked < 10, answer[0]["problem"])
    routes.THEMES.forget()
    # covers: agent:get.themes.shown -
    check("negative: ...a page is still drawn, in the site's colours", get("ann", HELPDESK, "shown")["theme"] == ember)
    why = refused(post, "ann", HELPDESK, "save", **{"for": "mine", "theme": ember})
    check("negative: ...and saving is refused, saying what is wrong", "fabric's database" in why, why)
    subprocess.run(["docker", "start", "postgres"], check=True, capture_output=True)
    ready()
    later = cache_mod.ThemeCache(clock=lambda: time.monotonic() + 60)
    check("Postgres back: read again", later.get("ann")["mine"] == plum and later.get("ann")["problem"] == "")
    forget_theme("ANN")
    routes.THEMES.forget()
    check("a person removed: one made again under the name starts with the site's", get("ann", HELPDESK)["mine"] is None)
    check("a theme changed through the rules is what the rules make", change_theme(plum, "light") == plum)
finally:
    testrun.remove("container", "postgres")
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
