#!/usr/bin/env python3
"""Run inside the test browser image (decision 2.1.8.15): sign in at Keycloak's own page in real headless Chromium,
once per name, as a person types it, and say what the page sent and what came of it (manual 1.6.3.21: fabric's
sign-in page sends a long name as the short one). Driven over Chromium's DevTools pipe (tests/setup/site/site_probe's
Pipe, mounted beside this file). Not a test itself: tests/keycloak/run.py reads what it prints.

    python3 signin_probe.py <scenario.json>
        url — the sign-in's address; resolve {name: address[:port]}; names [what is typed, ...];
        password_file — the person's password, read here and never printed
    prints one JSON line per name: {"typed", "sent" (the user name the page posted), "outcome" ("signed in",
        "refused: <the page's words>" or "no answer"), "script" (the address of fabric's script on the page, or ""),
        "loaded" (how that script arrived: its status, or why it did not; and the page's state when it was sent),
        "page" (after no answer: where the browser is and what the page says)}
"""
import json
import shutil
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, "/site")
from site_probe import Pipe  # noqa: E402

FIELD = "document.querySelector('#kc-form-login input[name=\"username\"]')"
# the page's own words for a refusal: under the field (an input's marked wrapper comes first and holds no text), or
# the page's alert
ERROR = ("(() => [...document.querySelectorAll('[id^=\"input-error-\"], .pf-m-danger, .kc-feedback-text')]"
         ".map(e => e.textContent.trim()).filter(Boolean)[0] || '')()")
SCRIPT = ("(() => { const s = [...document.scripts].find(x => x.src.includes('long-name.js'));"
          " return s ? s.src : ''; })()")


def value(cdp, session, expression):
    return cdp.send("Runtime.evaluate", {"expression": expression, "returnByValue": True},
                    session=session)["result"].get("value")


def waited(cdp, session, expression, seconds=40):
    """The expression's value once it is true, or None after the wait (the page between two addresses throws)."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            got = value(cdp, session, expression)
        except RuntimeError:
            got = None
        if got:
            return got
        time.sleep(0.3)
    return None


def script_loaded(events):
    """How fabric's script arrived, from the browser's own events: a name sent as typed is either the script's fault or
    a script that never came."""
    wanted, said = None, "not asked for"
    for m in events:
        p = m.get("params") or {}
        if m.get("method") == "Network.requestWillBeSent" and "long-name.js" in p["request"].get("url", ""):
            wanted, said = p["requestId"], "asked for"
        elif wanted and p.get("requestId") == wanted:
            if m["method"] == "Network.responseReceived":
                said = f"HTTP {p['response'].get('status')}"
            elif m["method"] == "Network.loadingFailed":
                said = f"failed: {p.get('errorText')}"
            elif m["method"] == "Network.loadingFinished":
                said += " complete"
    return said


def one(scenario, typed, password):
    profile = tempfile.mkdtemp(prefix="signin-probe-")
    cdp = Pipe(scenario.get("resolve"), profile)
    out = {"typed": typed, "sent": None, "outcome": "no answer", "script": ""}
    try:
        target = cdp.send("Target.createTarget", {"url": "about:blank"})["targetId"]
        s = cdp.send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        for domain in ("Page", "Runtime", "Network"):
            cdp.send(f"{domain}.enable", session=s)
        # the suite's other checks verify Keycloak's certificate; here it is the page's script that is looked at
        cdp.send("Security.setIgnoreCertificateErrors", {"ignore": True}, session=s)
        cdp.send("Page.navigate", {"url": scenario["url"]}, session=s)
        if not waited(cdp, s, f"!!{FIELD}"):
            out["outcome"] = "no sign-in form"
            return out
        out["script"] = value(cdp, s, SCRIPT) or ""
        out["loaded"] = script_loaded(cdp.events) + ", page " + str(value(cdp, s, "document.readyState"))
        cdp.events.clear()
        # typed into the fields and the button pressed, as a person does: the form's submit event runs
        value(cdp, s, f"{FIELD}.value = {json.dumps(typed)}; document.querySelector('#kc-form-login "
                      f"input[name=\"password\"]').value = {json.dumps(password)}; "
                      "document.querySelector('#kc-form-login [type=\"submit\"]').click(); true")
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline and out["outcome"] == "no answer":
            try:
                refusal = value(cdp, s, f"{FIELD} ? {ERROR} : ''")
            except RuntimeError:
                refusal = ""
            for m in cdp.events:
                request = (m.get("params") or {}).get("request") or {}
                if m.get("method") != "Network.requestWillBeSent":
                    continue
                if request.get("method") == "POST" and "login-actions/authenticate" in request.get("url", ""):
                    body = request.get("postData")
                    if body is None:
                        body = cdp.send("Network.getRequestPostData", {"requestId": m["params"]["requestId"]},
                                        session=s).get("postData", "")
                    out["sent"] = (urllib.parse.parse_qs(body).get("username") or [""])[0]
                elif "code=" in request.get("url", "") and "login-actions" not in request.get("url", ""):
                    out["outcome"] = "signed in"
            cdp.events.clear()
            if out["outcome"] == "no answer" and refusal and out["sent"] is not None:
                out["outcome"] = "refused: " + refusal[:120]
            time.sleep(0.3)
        if out["outcome"] == "no answer":       # what the page shows, for the failure's detail
            try:
                out["page"] = value(cdp, s, "location.pathname + ' | ' + document.body.innerText.slice(0, 300)")
            except RuntimeError as exc:
                out["page"] = str(exc)
        return out
    finally:
        cdp.close()
        shutil.rmtree(profile, ignore_errors=True)


def main():
    with open(sys.argv[1]) as f:
        scenario = json.load(f)
    with open(scenario["password_file"]) as f:
        password = f.read()
    for typed in scenario["names"]:
        try:
            print(json.dumps(one(scenario, typed, password)), flush=True)
        except Exception as exc:          # one name's failure is reported, the rest still tried
            print(json.dumps({"typed": typed, "error": str(exc)}), flush=True)


if __name__ == "__main__":
    main()
