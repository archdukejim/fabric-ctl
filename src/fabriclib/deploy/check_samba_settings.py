import re

from fabriclib.common.errors import ValidationError
from fabriclib.samba.check_kerberos_policy import DEFAULT, check_kerberos_policy
from fabriclib.samba.check_password_policy import check_password_policy
from fabriclib.samba.check_tier_policies import check_tier_policies
from fabriclib.samba.dc_name_problem import dc_name_problem
from fabriclib.samba.netbios_problem import netbios_problem
from fabriclib.samba.signin_suffix_problem import signin_suffix_problem
from fabriclib.samba.suggested_ad_domain import suggested_ad_domain
from fabriclib.setup.common.renew_days import MAX_RENEW_DAYS

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_NETBIOS = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,14}$")


def check_samba_settings(v):
    """Purpose: refuse a Windows-domain configuration fabric cannot provision correctly (manual 1.6.5, 1.1.9.8),
             before anything is rendered: the domain (2.1.6.11), the NetBIOS names, the password policy (2.1.6.13).
    Inputs:  v — rendered settings: ad_domain, ad_same_domain_ack, domain, dc_name, ad_netbios, ad_signin_suffix,
             ad_signin_suffixes_extra, ad_password_policy,
             ad_tier_password_policies, ad_kerberos_policy, ad_old_password_minutes, ad_rpc_ports, host_join_domain,
             host_machine_password_renew_days.
    Returns: None.
    Fails:   ValidationError naming the first problem: no or an invalid ad_domain; ad_domain equal to fabric's domain
             (same-domain mode, 1.6.3.19) without ad_same_domain_ack: true beside it; the name above fabric's domain
             (parent mode, not built); a Domain short name Windows cannot use
             (more than 15 characters, only digits, or this host's own name: netbios_problem, 1.6.3.20); a DC name
             it cannot have (dc_name_problem, 2.1.6.45); a sign-in suffix that is not a DNS name of two labels
             or more, is the AD domain itself or is listed twice, or a list of extras that is not a list
             (signin_suffix_problem, 1.6.3.21); the password
             policy's (check_password_policy) and the tiers' (check_tier_policies, when set); the Kerberos ticket
             policy's
             (check_kerberos_policy); an invalid old-password
             window or RPC range; a host_join_domain that is not true or false; a host_machine_password_renew_days that
             is not a whole number from 0 to 999.
    Feeds:   deploy/check_settings."""
    ad, domain = str(v.get("ad_domain") or ""), str(v.get("domain") or "").lower()
    labels = ad.split(".")
    if not ad:
        raise ValidationError("ad_domain is required: the directory's AD domain, chosen once (manual 1.1.9.8; "
                              f"suggested: {suggested_ad_domain(domain) or 'ad.<parent of ' + domain + '>'})")
    if (len(labels) < 2 or not all(_LABEL.match(x) for x in labels) or len(ad) > 253
            or labels[-1] in ("local", "localhost")):
        raise ValidationError(f"ad_domain {ad!r} is not a valid DNS domain of two labels or more")
    if ad == domain and v.get("ad_same_domain_ack") is not True:
        raise ValidationError(f"ad_domain is fabric's own domain ({ad}): that is same-domain mode, where fabric's "
                              "DNS records are kept in the directory and the choice is permanent, as the AD domain "
                              "is (manual 1.6.3.19). Set ad_same_domain_ack: true beside it to confirm, or name a "
                              f"separate AD domain ({suggested_ad_domain(domain) or 'a sibling of ' + domain})")
    if domain.endswith("." + ad):
        raise ValidationError(f"ad_domain {ad} is the name above fabric's domain {domain}: that is parent mode, "
                              "which is not built (manual 1.6.3.19). Use fabric's own domain, or a name beside it")
    if not _NETBIOS.match(str(v.get("ad_netbios") or "")):
        raise ValidationError(f"ad_netbios, the Domain short name, {v.get('ad_netbios')!r}: at most 15 letters, "
                              "digits or hyphens, in upper case")
    problem = netbios_problem(v.get("ad_netbios"), v.get("hostname") or "")      # the DC's name: checked below
    if problem:
        raise ValidationError(f"ad_netbios: {problem} (1.6.3.20)")
    problem = dc_name_problem(v.get("dc_name"), v.get("ad_netbios") or "")
    if problem:
        raise ValidationError(f"dc_name, the domain controller's name (2.1.6.45): {problem}")
    suffix, extras = str(v.get("ad_signin_suffix") or ""), v.get("ad_signin_suffixes_extra") or []
    if not isinstance(extras, list) or not all(isinstance(x, str) for x in extras):
        raise ValidationError(f"ad_signin_suffixes_extra {extras!r} must be a list of names (1.6.3.21)")
    seen = []
    for key, name in [("ad_signin_suffix", suffix)] * bool(suffix) + [("ad_signin_suffixes_extra", x) for x in extras]:
        problem = signin_suffix_problem(name, ad, seen)
        if problem:
            raise ValidationError(f"{key}: {problem} (1.6.3.21)")
        seen.append(name)
    policy = v.get("ad_password_policy") or {}
    check_password_policy(policy)
    if v.get("ad_tier_password_policies"):            # the tiers' own (2.1.6.71), once setup has added them
        check_tier_policies(v["ad_tier_password_policies"])
    check_kerberos_policy(v.get("ad_kerberos_policy") or dict(DEFAULT))
    if not 0 <= int(v.get("ad_old_password_minutes", 0)) <= 99999:
        raise ValidationError("ad_old_password_minutes must be from 0 to 99999")
    if not isinstance(v.get("host_join_domain", True), bool):
        raise ValidationError(f"host_join_domain {v.get('host_join_domain')!r} must be true or false (manual 1.6.11.8)")
    days = v.get("host_machine_password_renew_days", 0)
    if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= MAX_RENEW_DAYS:
        raise ValidationError(f"host_machine_password_renew_days {days!r} must be a whole number from 0 (never "
                              f"renewed) to {MAX_RENEW_DAYS} days (manual 1.6.11.12)")
    m = re.fullmatch(r"(\d+)-(\d+)", str(v.get("ad_rpc_ports") or ""))
    if not m or not 1024 < int(m.group(1)) <= int(m.group(2)) <= 65535:
        raise ValidationError(f"ad_rpc_ports {v.get('ad_rpc_ports')!r} must be a range low-high above 1024")
