"""The carry-over's parts (manual 1.3.7.16.2, 1.3.7.17): their order, where each runs, and the settings that are
never carried. Constants only; carried_settings and run_carry_over_command read them."""

# plan: the address plan (1.10.4); machines: a list of what still has to join (2.1.3.14)
ORDER = ("settings", "pki", "dns", "plan", "people", "signin", "machines")
BUILT = ("settings", "pki", "dns", "plan", "people", "signin", "machines")      # the parts this release runs
BEFORE_SETUP = ("settings", "pki")              # run on a host where fabric is installed and not set up
WORK_DIR = "/root/fabric-carry-over"            # before setup: the settings file for setup, and the record
RECORD = "carry-over.json"

# the dns part's settings: merged into a set-up install name by name (merge_dns). The DNS filter's are plain
# settings and go with the settings part
DNS_KEYS = ("dns", "tsig_keys", "bind_acls", "bind_acl_policies", "linked_zones")

# never carried: the permanent settings, the host's own, and what a render makes from them (1.3.7.16.2)
LEFT_OUT = {"domain", "domain_file", "hostname", "host_ip", "lan_cidr", "lan_gateway", "dns_server", "dc_name",
            "site_name", "webui_hostname", "org_domain", "ldap_base_dn", "federation_endpoint",
            "install_was_ready", "dns_fabric_own", "deploy_base_dir"}
LEFT_OUT_PREFIXES = ("ad_", "image_", "hostname_")
# carried all the same: the domain's policies, which are the owner's rules for people and not the domain's name.
# Left out, they would go back to setup's defaults without a word
CARRIED_POLICIES = ("ad_password_policy", "ad_tier_password_policies", "ad_kerberos_policy",
                    "ad_old_password_minutes")
