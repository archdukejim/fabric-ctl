import urllib.parse

from fabriclib.common.errors import ValidationError
from fabriclib.dns_filter.common.adguard_api import adguard_api
from fabriclib.dns_filter.common.adguard_password import adguard_password
from fabriclib.dns_filter.common.list_id import list_id


def blocked_parents(v, password=None, call=adguard_api):
    """Purpose: the domains above fabric's own that a ticked list blocks (manual 1.12.3.NEW-parent-blocked): the names
             beside fabric's domain then do not resolve, while fabric's own do. AdGuard Home is asked, so its rules'
             syntax and the owner's allow rules count; it logs no query for it.
    Inputs:  v — rendered vars (domain, dns_filter_lists, ip_adguard, deploy_base_dir); password — adguard_api_password
             (None: read from fabric's secrets); call — adguard_api (tests).
    Returns: {"blocked": [{"name", "lists": [the lists' names]}], nearest domain first, "error": "" or why AdGuard could
             not be asked}.
    Fails:   never.
    Feeds:   dns_filter/filter_overview (the DNS filter tab), show_filter_status."""
    labels = str(v.get("domain") or "").strip(".").lower().split(".")
    parents = [".".join(labels[i:]) for i in range(1, len(labels))]
    if not parents:
        return {"blocked": [], "error": ""}
    names = {f"/lists/{list_id(x['url'])}.txt": x.get("name") or x["url"] for x in v.get("dns_filter_lists") or []}
    try:
        password = adguard_password(v) if password is None else password
        status = call(v, password, "GET", "/control/filtering/status", timeout=5) or {}
        ids = {f.get("id"): f.get("url") or "" for f in status.get("filters") or []}
        blocked = []
        for parent in parents:
            path = "/control/filtering/check_host?" + urllib.parse.urlencode({"name": parent})
            r = call(v, password, "GET", path, timeout=5) or {}
            if str(r.get("reason") or "").startswith("FilteredBlack"):
                urls = [ids.get(x.get("filter_list_id"), "") for x in r.get("rules") or []]
                lists = sorted({names.get(u) or u for u in urls if u})
                if lists:                      # without one it is the owner's own rule: meant
                    blocked.append({"name": parent, "lists": lists})
        return {"blocked": blocked, "error": ""}
    except (ValidationError, KeyError) as e:
        return {"blocked": [], "error": str(e)}
