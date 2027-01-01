from fabriclib.samba.same_domain import same_domain


def file_zones(v, context=None):
    """Purpose: the zones BIND serves from a file rendered from zone.j2, with the records each is rendered from:
             every zone of `dns` (the domain's own under its key), but in same-domain mode not the domain's, which
             is AD's and has no file (manual 1.4.1.15), and then also each challenge zone, which holds nothing of
             fabric's but its SOA and NS (1.4.1.15.4: its key writes the rest).
    Inputs:  v — rendered settings: domain, ad_domain, dns; context — the render's context: challenge_zones
             (check_rendered's), or None.
    Returns: list of (zone name, records dict), `dns`' zones in their order, then the challenge zones.
    Fails:   never.
    Feeds:   deploy/render_templates (a full apply), dns/publish_plan_records (Sync now)."""
    mode = same_domain(v)
    out = []
    for key, records in (v.get("dns") or {}).items():
        if key == "dynamic_zone_var" and mode:
            continue
        out.append((v.get("domain") if key == "dynamic_zone_var" else key, records or {}))
    for entry in (context or {}).get("challenge_zones") or []:
        out.append((entry["zone"], {}))
    return out
