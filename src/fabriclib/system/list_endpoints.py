from fabriclib.pki.common.ca_files import ca_files
from fabriclib.pki.common.describe_cert import describe_cert
from fabriclib.pki.common.to_pem import to_pem
from fabriclib.system.version_info import version_info


def _root(v):
    """Purpose: fabric's root certificate, for a product to hand to what it deploys and to compare with its own.
    Inputs:  v — fabric vars: deploy_base_dir (the CA's files, pki/common/ca_files), hostname_stepca.
    Returns: {"root_pem": the first certificate of root_ca.crt, "root_sha256": its colon hex fingerprint, "url":
             where the CA's files are published (manual 1.5.1.6)}.
    Fails:   OSError when the root is missing or unreadable; ValidationError when it holds no certificate.
    Feeds:   list_endpoints."""
    with open(ca_files(v)[0]) as f:
        pem = to_pem(f.read(), "cert")[0]
    return {"root_pem": pem, "root_sha256": describe_cert(pem)["sha256"],
            "url": f"http://{v['hostname_stepca']}/certs/"}


def list_endpoints(v):
    """Purpose: where this site's services are, for a product that builds on fabric (manual
             1.3.3.NEW-endpoints-call): sign-in, ACME, the root to trust, DNS, the directory and time. Addresses
             only: never a secret or an account.
    Inputs:  v — fabric vars: domain, site_name, hostname_keycloak, webui_realm (else domain), hostname_stepca,
             cert_service_days, deploy_base_dir, host_ip, dns_filter, bind_dns_port, hostname_dc, ad_base_dn,
             ad_realm, ntp_serve.
    Returns: {"fabric": {"version", "site", "domain"}, "oidc": {"issuer", "discovery"}, "acme": {"directory",
             "names", "days"}, "ca": see _root, "dns": {"servers": [{"address", "port"}], "domain"}, "ldap":
             {"url", "base_dn", "realm"} or None where the site has no directory, "ntp": {"servers": [address]} or
             None where chrony serves no network (ntp_serve off). The DNS port is 53 where the DNS filter's
             resolver answers clients, else bind_dns_port (manual 1.12.2).
    Fails:   KeyError for a missing setting; OSError and ValidationError from _root.
    Feeds:   agent route GET /v1/endpoints (agent/get_route); run_endpoints_command (`fabricctl endpoints`)."""
    issuer = f"https://{v['hostname_keycloak']}/realms/{v.get('webui_realm') or v['domain']}"
    filtered = str(v.get("dns_filter") or "bind").lower() == "bind"
    return {
        "fabric": {"version": version_info()["version"], "site": v.get("site_name", ""), "domain": v["domain"]},
        "oidc": {"issuer": issuer, "discovery": f"{issuer}/.well-known/openid-configuration"},
        "acme": {"directory": f"https://{v['hostname_stepca']}/acme/acme/directory",
                 "names": f"<name>.{v['domain']}", "days": int(v.get("cert_service_days", 47))},
        "ca": _root(v),
        "dns": {"servers": [{"address": v["host_ip"], "port": 53 if filtered else int(v.get("bind_dns_port", 53))}],
                "domain": v["domain"]},
        "ldap": {"url": f"ldaps://{v['hostname_dc']}:636", "base_dn": v.get("ad_base_dn", ""),
                 "realm": v.get("ad_realm", "")} if v.get("hostname_dc") else None,
        "ntp": {"servers": [v["host_ip"]]} if v.get("ntp_serve", True) else None,
    }
