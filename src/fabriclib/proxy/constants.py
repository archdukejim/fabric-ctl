"""The proxied apps' fixed values (manual 1.8.10): defaults, fabric's own container names, and what an app's custom
nginx section may hold."""

# an app's settings and their defaults (1.8.10.5)
DEFAULTS = {"scheme": "http", "sign_in": True, "sign_in_groups": [], "websockets": True, "max_body": "16m",
            "rate": {"per_second": 10, "burst": 50}, "custom": "", "enabled": True}

# the group an app that signs in allows when none is set (owner, 2026-12-18): AD's Domain Users, every person of the
# directory. It is each person's primary group, which the groups claim never carries, and Keycloak admits exactly the
# directory's enabled people (1.6.3.11), so the gate is asked for no group when it is listed (1.8.10.9)
EVERYONE = "Domain Users"

# fabric's own containers and the gate's: never an app's upstream (1.8.10.5)
FABRIC_CONTAINERS = {"adguard-filter", "apps-auth", "bind9", "bind9-resolver", "fabric-web", "fluentbit",
                     "freeradius", "kea-ddns", "kea-dhcp4", "keycloak", "nginx", "openbao", "postgres", "samba",
                     "step-ca"}

# the directives a custom section may hold (1.8.10.7): an allow-list; widening it is a design change (5.5)
ALLOWED = {"location", "proxy_set_header", "proxy_hide_header", "proxy_connect_timeout", "proxy_read_timeout",
           "proxy_send_timeout", "proxy_buffering", "proxy_buffer_size", "proxy_redirect", "proxy_cookie_path",
           "proxy_http_version", "add_header", "client_max_body_size", "rewrite", "return", "limit_except",
           "sub_filter"}
ALLOWED_PREFIXES = ("gzip",)
# inside limit_except only: what it is for (who may use the other methods)
LIMIT_EXCEPT_ONLY = {"allow", "deny"}
# never accepted, whatever a later allow-list says (1.8.10.7), with why
NEVER = {"include": "it reads another file", "load_module": "it loads code into nginx",
         "listen": "fabric sets where the app is served", "server_name": "fabric sets the app's name",
         "root": "nginx's folders hold every certificate's private key",
         "alias": "nginx's folders hold every certificate's private key",
         "resolver": "fabric sets how nginx finds the app"}
NEVER_PREFIXES = {"ssl_": "fabric sets the app's certificate"}
NEVER_SUFFIXES = {"_pass": "the upstream is fabric's setting, and must never reach fabric's own network"}
# blocks a custom section may open
BLOCKS = {"location", "limit_except"}

# where the apps' files live, under nginx's folder (1.8.10.6, 1.8.10.17)
APPS_DIRS = ("apps.d", "apps.next", "apps.good", "apps.failed", "apps.run")

# what nginx says itself on an app's name when it has no answer from the app (1.4.2.NEW-hosted-pages): {status: (the
# heading, what happened and who can help)}. The app's own errors are never replaced
APP_ERRORS = {
    403: ("You cannot open this app", "You are signed in, but your account is not in a group that may open it. Ask the "
                                      "person who runs this network for access."),
    429: ("Too many requests", "This browser asked for more than the app allows at once. Wait a few seconds, then try "
                               "again."),
    500: ("Sign-in is not answering", "The app needs to know who you are, and fabric could not check. Try again in a "
                                      "minute. If it stays, tell the person who runs this network."),
    502: ("This app is not answering", "It may be stopped or still starting. Try again in a minute. If it stays, tell "
                                       "the person who runs this network."),
    504: ("This app took too long", "It started to answer and did not finish in time. Try again. If it stays, tell the "
                                    "person who runs this network."),
}
