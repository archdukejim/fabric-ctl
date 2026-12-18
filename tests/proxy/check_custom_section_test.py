#!/usr/bin/env python3
"""An app's custom nginx section (proxy/check_custom_section, proxy/nginx_statements; manual 1.8.10.7): the allow-list,
each directive never accepted refused with its name and line, and text nginx would read differently refused.

    python3 tests/proxy/check_custom_section_test.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.check_custom_section import check_custom_section  # noqa: E402
from fabriclib.proxy.nginx_statements import nginx_statements  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def refused(text):
    try:
        check_custom_section(text)
    except ValidationError as e:
        return str(e)
    return ""


GOOD = """# the app's API takes larger uploads, read-only for other methods
location /api/ {
    client_max_body_size 64m;
    proxy_read_timeout 120s;
    proxy_set_header X-Script-Name /api;
    limit_except GET HEAD { deny all; }
}
add_header X-Frame-Options "SAMEORIGIN" always;
gzip on;
gzip_types text/css application/json;
rewrite ^/old/(.*)$ /new/$1 permanent;
"""
check("positive: an allowed section passes, line endings made \\n", check_custom_section(GOOD.replace("\n", "\r\n"))
      == GOOD.rstrip(), refused(GOOD))
check("positive: empty is allowed", check_custom_section("") == "" and check_custom_section(None) == "")

for text, word in [("include /etc/nginx/certs/x;", "include"), ("load_module x.so;", "load_module"),
                   ("listen 8443;", "listen"), ("server_name evil;", "server_name"), ("ssl_certificate x;", "ssl_"),
                   ("location / {\n  root /etc/nginx;\n}", "root"), ("location /k { alias /etc/nginx/certs/; }", "alias"),
                   ("resolver 8.8.8.8;", "resolver"), ("location / { proxy_pass http://openbao:8200; }", "proxy_pass"),
                   ("location / { fastcgi_pass x; }", "fastcgi_pass"), ("location / { grpc_pass x; }", "grpc_pass")]:
    err = refused(text)
    check(f"negative: `{word}` is never accepted, named with its line", "never accepted" in err and "line" in err, err)
err = refused("\n\nset $x 1;")
check("negative: a directive off the allow-list: named, line 3", "line 3" in err and "`set`" in err, err)
err = refused("if ($host) { return 403; }")
check("negative: `if` is not on the allow-list", "`if`" in err, err)
err = refused("deny all;")
check("negative: deny outside limit_except is refused", "`deny`" in err, err)
err = refused("limit_except GET { deny all; }")
check("negative: limit_except outside a location is refused", "inside a `location`" in err, err)
err = refused("proxy_set_header X-Foo 1;")
check("negative: proxy_set_header at the server's level must go in a location", "inside a `location`" in err, err)
err = refused("location / { proxy_set_header X-Auth-Request-User admin; }")
check("negative: the sign-in's header is fabric's", "who signed in" in err, err)
err = refused("location / { add_header a b; ")
check("negative: an unclosed brace", "not closed" in err, err)
err = refused("add_header a b; }")
check("negative: a brace that closes nothing", "closes no block" in err, err)
err = refused("add_header a b")
check("negative: a statement not ended by ;", "not ended" in err, err)
# what nginx reads differently: a quote inside a word is a plain character to nginx, which here would hide a statement
err = refused('add_header a"; include /x; #" b;')
check("negative: a quote inside a word is refused (nginx would read the include)", "inside a word" in err, err)
err = refused("add_header a\\; include /x;")
check("negative: a backslash inside a word is refused", "backslash" in err, err)
err = refused("add_header x ${y};")
check("negative: a variable in braces is refused", "${" in err, err)
err = refused("add_header x\x01 y;")
check("negative: a control character is refused", "control character" in err, err)
err = refused("location / {\n" + "add_header a b;\n" * 2000 + "}")
check("negative: more than 16 KiB is refused", "16 KiB" in err, err)

st = nginx_statements('add_header X "a; b" always; # c\nlocation /x { gzip on; }')
check("positive: a quoted ; stays inside its string, a comment is skipped",
      st[0]["args"] == ["X", "a; b", "always"] and st[0]["raw"] == ["add_header", "X", '"a; b"', "always"]
      and st[1]["block"][0]["name"] == "gzip", st)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
