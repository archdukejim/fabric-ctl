# tests/lab

Suites on real machines, never the house's LAN: the first Hyper-V test machines (manual 2.3.1.9.6) and gaming-23's
lab of campaigns (manual 3.1.5).

| File | What |
|---|---|
| `dhcp.sh` | 0.8's DHCP beyond the host's LAN (manual 1.10.3.8, the gate for 0.8), on the first Hyper-V machines: fabric serving its second interface; real Ubuntu clients get a lease from the pool, fabric's DNS and a route to `host_ip`, their name and PTR, fabric's pages by name; a reservation; a guest subnet DNS only; off and on again from `fabricctl dhcp`; doctor |
| `dhcp_vars.yaml` | fabric's settings for the lab's `dhcp` campaign (manual 3.1.5.10): the root DC on `g23-vm-ub24-1`, Kea on its NIC `lab`, VLAN 10's subnet relayed by the router |
| `dhcp_campaign.sh` | The lab's `dhcp` campaign (manual 3.1.5.10, 1.10.4.39), from Git Bash: the plan from the CLI, ping-check, both clients leased through the router's relay with their names and PTRs, a reservation, a name set by hand, an option, a scan, the plan poll, the CLI's refusals, then the console checks |
| `dhcp_console.py` | The campaign's console checks, as root on the fabric VM: the Directory Administrator's VLAN, Sync now, scan and option through Networks and DHCP options with Apply; a person with `dhcp:write` and no networks grant refused at hold; an auditor shown no form |
| `console_session.py` | A person's console session driven like a browser (Keycloak's sign-in, CSRF, Apply and its Review), for `dhcp_console.py` |
| `joined_campaign.sh` | The lab's `joined` campaign (manual 3.1.5.11, decision 2.1.1.48), from Git Bash: the fabric host's own join, a Linux member (ub26-2) and a Windows member (ws25-1) checked after each of fabric's own changes: an upgrade from the floor, every image updated and rolled back, a restart and a reboot, a restore from an export, a move to a new address, the host renamed. Written 2026-10-31, not run yet |
| `joined_vars.yaml` | fabric's settings for the `joined` campaign: the dhcp campaign's, so Keycloak, the console and Kea's images are updated and rolled back with the rest |
| `lab_secret_test.py` | The lab passwords on the build VM (manual 3.1.5.3, 2.1.1.99.2): generated once, owner-only (`0700`, `0600`), reused, a wider mode tightened; a link or a folder refused, saying why |
| `ubuntu_seed_test.py` | The Ubuntu seeds' network (manual 3.1.5.3, 3.1.5.14), pure: the build VM's own `wan` by DHCP and its lab NIC with no default route; every other VM through the router |
| `web_guided_lab.py` | Web-guided setup's clean-machine run (manual 3.1.5.13, 1.3.6.8), from the build VM (3.1.5.14): the package on a fresh `g23-vm-ub24-1`, `sudo fabricctl setup` in a real terminal, Guided in a real browser, every default, through to Finish and the host's state after |
| `dot1x_scripts.sh` | The generated 802.1X scripts on a Windows VM's PowerShell 5.1 (manual 3.1.5.12, decision 2.1.11.4), from Git Bash: syntax and import only, never run |
| `dot1x_scripts_make.py` | Generates both scripts by the console's own function, and the three broken ones the check must catch |
| `dot1x_scripts_check.ps1` | Runs on the VM: the version is 5.1, both parse, each command, parameter and module resolves |
| `rebuild_campaign.sh` | The lab's `rebuild` campaign (manual `3.1.5.17`, decision 2.1.3.13, the acceptance test of 1.3.7.16.5), from Git Bash: an install with the AD domain apart rebuilt in same-domain mode by the carry-over while a Caddy (HTTP-01), an nginx (DNS-01) and an app that signs people in through fabric run untouched on another VM; after it the same certificates, records and sign-in, and both proxies renew `OLD=published` sets the old install up from the published release and upgrades it to the build before its bundle (`3.1.5.NEW-rebuild-from-published`) |
| `rebuild_vars.yaml` | fabric's settings for the `rebuild` campaign's old install: the AD domain apart, the names the proxies serve and proxy to, no secret |
| `rebuild_proxies.sh` | Runs on `ub26-2`: Caddy, nginx with certbot's rfc2136 plugin, what they proxy to and the app, set up once against the old install; `renew` makes both renew now |
| `rebuild_app.py` | The campaign's app behind Caddy: signs a person in through fabric with its client secret and says who the token names; standard library only |
| `rebuild_client.sh` | Runs on the router: what a client that trusts only the old root sees of fabric's DNS and of each proxy, one line per fact |
| `linked_zones.sh` | Two whole fabrics that are not federated, each linking a zone of the other (2.1.4.19): names through the links from a machine without fabric, BIND's referral, `doctor`, the refusals, the other fabric stopped, a restart, the links removed (3.1.5.15) |
| `linked_vars.yaml` | The second fabric's settings for `linked_zones.sh`, no secret in them |
| `netboot_boot.sh` | Two machines with no system boot from fabric's netboot preset (design 1.10.4.49, point 4; manual 3.1.5, the netboot boot), from Git Bash: starts the build VM's part, then the machines, and stops them however it ends |
| `netboot_boot.py` | Its part on the build VM: Kea from fabric's image and templates with one preset, a stand-in boot server (TFTP with Debian's iPXE, a web server with one script), the checks from what each firmware asked for and fetched |
