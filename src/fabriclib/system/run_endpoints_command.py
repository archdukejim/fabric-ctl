import json

from fabriclib.system.list_endpoints import list_endpoints

USAGE = """usage: fabricctl endpoints [--json]
  Where this site's services are, for a product that builds on fabric: sign-in (OIDC), ACME, the root CA, DNS, the
  directory (LDAP) and time. Addresses only, never a secret. --json: as GET /v1/endpoints answers (manual
  1.3.3.NEW-endpoints-call)."""


def _lines(out):
    """Purpose: the endpoints as lines a person reads.
    Inputs:  out — list_endpoints' result.
    Returns: list of str, one per value; a service the site does not offer says so.
    Fails:   KeyError when out lacks a field.
    Feeds:   run_endpoints_command."""
    dns = ", ".join(f"{s['address']} port {s['port']}" for s in out["dns"]["servers"])
    ldap, ntp = out["ldap"], out["ntp"]
    return [f"fabric {out['fabric']['version']}, site {out['fabric']['site']}, domain {out['fabric']['domain']}",
            f"sign-in (OIDC issuer): {out['oidc']['issuer']}",
            f"ACME directory:        {out['acme']['directory']}",
            f"  names {out['acme']['names']}, certificates live {out['acme']['days']} days",
            f"root CA (SHA-256):     {out['ca']['root_sha256']}",
            f"  its files:           {out['ca']['url']}",
            f"DNS:                   {dns} (domain {out['dns']['domain']})",
            f"directory (LDAP):      {ldap['url']}, base {ldap['base_dn']}, realm {ldap['realm']}" if ldap
            else "directory (LDAP):      not offered at this site",
            f"time (NTP):            {', '.join(ntp['servers'])}" if ntp
            else "time (NTP):            not offered at this site"]


def run_endpoints_command(v, args):
    """Purpose: `fabricctl endpoints [--json]` (manual 1.3.3.NEW-endpoints-call): only routes and prints.
    Inputs:  v — rendered vars; args — list of str after `endpoints`.
    Returns: exit status: 0 printed, 2 usage (any word but --json).
    Fails:   KeyError, OSError and ValidationError from list_endpoints (propagate).
    Feeds:   cli.main."""
    if args not in ([], ["--json"]):
        print(USAGE)
        return 2
    out = list_endpoints(v)
    print(json.dumps(out, indent=2) if args else "\n".join(_lines(out)))
    return 0
