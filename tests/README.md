# tests

Suites prove behaviour against real containers ([3.1.2](../docs/volume_3_installation/3.1.2-automated-tests.md#312-automated-tests)). Run them with
`sudo tests/run-all.sh [suite ...]` (all but `sandbox` by default); each suite
writes its log to `$FABRIC_TEST_OUT` (default `/tmp/fabric-tests-<run id>`). The `docs`
suite needs no Docker or root and also runs alone: `python3 tests/docs/run.py`. Two runs from different worktrees
never take each other's containers, networks or subnets: [tests/common/test_run.py](common/test_run.py) (3.1.2.6).

| Suite | Where | What it proves |
|---|---|---|
| `docs` | [docs/](docs/), [ci/](ci/), [dev/](dev/) | Every function documented (Purpose/Inputs/Returns/Fails/Feeds), the function reference (manual 1.17) current, docs and code agree, every file reviewed; CI keeps no log holding a secret of its run and runs the full set before `main` (3.1.2.4); a branch lands with its topics numbered and nothing lost (3.1.4.3) |
| `lint` | [lint/](lint/) | ruff (Python, `pyproject.toml`) and shellcheck (shell) from their pinned images: no findings in `src/`, `scripts/`, `tests/` (decision 2.1.1.15); every product file parses on Python 3.10 (2.1.1.43); no `input()`/`getpass()` outside `ask()` (1.1.5.6) |
| `deploy` | [deploy/](deploy/), [agent/](agent/), [proxy/](proxy/) | Proxied apps' checks, files and fallback, with no container (1.8.10); An apply's measured rollout: one service at a time in dependency order, health-gated, stopped at the first failure (2.1.14.15), systemd stood in for; the resolver's flush after it, and a change's warning on the Review (2.1.4.9); the vars.yaml an apply installs, without what the address plan lays over it (1.10.4.14) |
| `consent` | [consent/](consent/), [common/](common/), [setup/](setup/) | Asking before fabric changes the host: answers, questions, the subset rule, declined groups, the `fabric-*` accounts and their move, no containers; `ask()`, the one place a question is asked (manual 1.1.5.6); `samba/writable_server_test.py`, the one choice of the DC a domain write goes to (2.1.6.52) |
| `backup` | [backup/](backup/) | Backups: a bundle made, checked and opened with the real age, zstd and tar; every vars.yaml key and fabric folder in exactly one section (manual 1.3.7.14); and [carryover/](carryover/), the carry-over from a bundle (1.3.7.16.5) |
| `render` | `render.py` | Every template renders from `vars.yaml.j2`; security properties of the rendered configs; every module imports |
| `nginx` | `nginx_check.sh` | The rendered nginx configuration passes `nginx -t` in the pinned image |
| `zone` | `zone_test.py`, [dns/](dns/), [dns_filter/](dns_filter/), [menu/](menu/) | `deploy.py`'s zone deployment with `rndc` stubbed: unchanged records ignored, changed zones found, fresh mtime, BIND's late write detected and the swap repeated, stale journal removed; before a restart, BIND's write waited for (2.3.1.22); the names an apply changes found and flushed at the resolver (1.10.4.44, 2.1.4.9), the DHCP subzone given the 30 s negative TTL (2.1.4.9) |
| `zones` | [zones/](zones/) | Zones added and removed in seconds (1.4.1.3) with real BIND and resolver containers: through fabric-agent's routes and the menu, every refused name, the rollback when a reload fails, removal refused while a TSIG key names the zone; TSIG keys by mode, Edit names and records with their aliases (2.1.4.12 to 2.1.4.14) checked with nsupdate against the same BIND |
| `webui` | [webui/](webui/), [theme/](theme/) | The web UI container against a mock Keycloak and the real fabric-agent; the dev preview |
| `pki` | [pki/](pki/) | Manual PKI against a real Step-CA |
| `resolver` | [resolver/](resolver/) | The DNS filter's BIND resolver (real containers, run as its compose file says): the list converter, refused settings and clients, fabric's zone never filtered, lists and the owner's rules, logs, reloads, the list job; the query log and statistics in Postgres |
| `ntp` | [ntp/](ntp/) | Time: chrony from fabric's generated config (real containers): serving the LAN and refusing others, a site syncing from its upstream site, the settings and what they refuse |
| `federation` | [federation/](federation/) | Invitations, the federation endpoint, a site joining an upstream (real Step-CA) and directory replication between two real 389-DS (M5) |
| `openbao` | [openbao/](openbao/) | OpenBao: unlock methods (key file, USB, security key, KMIP), rotation, fabric's secrets, policies, break glass |
| `fluentbit` | [fluentbit/](fluentbit/) | Log forwarding to TLS syslog and Elasticsearch receivers |
| `kea` | [kea/](kea/) | Kea DHCP with DDNS into BIND, real DHCP clients; ping-check and the scan on a real network; a changed file taken by config-reload, and Kea's DNS key replaced (2.1.10.45, 2.1.10.42) |
| `ipam` | [ipam/](ipam/), [dhcp/](dhcp/) | The address manager's model with no container (1.10.4.3): its rules, suggestions and the plan's small parts, its commands, the upgrade, Kea and DNS rendered from the plan, the plan poll, Sync now and the hourly cleanup of DHCP names left behind, ping-check and the scans, here and at another site, and the agent's routes for them (areas 4 to 7 of the port, 1.10.4.41) |
| `settings` | [settings/](settings/), [sizing/](sizing/), [speed/](speed/), [system/](system/), [clients/](clients/) | The host's memory as setup measures it (1.2.4.2.1). Where a site's services are, for a product, and `fabricctl endpoints` (1.3.3.5). The API for other products with no container (1.3.3.3): a client's names, routes, roles, limit, secret file and token, fabric-agent's decision and the door's handler. What a process keeps between requests (2.1.8.35). The sizing advice's table, alerts and command (1.8.8.8). The setup wizard with no container (manual 1.8.5): the settings file's round trip, what an import ignores and why, every wizard setting's refusal, the plan and its memory plan, a stale plan refused, the apply audited; `fabricctl settings`; the agent's routes and permission, the console's steps, plan, Apply after a recent sign-in, import and export |
| `freeradius` | [freeradius/](freeradius/) | 802.1X against a real 389-DS: EAP-TLS, EAP-TTLS, MAB, refusals |
| `samba` | [samba/](samba/) | The Windows domain controller: settings (2.1.6.11, 2.1.6.13), the rendered container, what changes around it; a real DC converged twice, the policy, the GPOs, BIND serving the AD zone through DLZ with signed updates, and the refusals (unsigned updates, another site, service accounts, short or wrong passwords); grants on real joined members (sssd), `fabricctl domain grant` and its routes |
| `keycloak` | [keycloak/](keycloak/) | Keycloak on fabric's directory (Samba AD): bootstrap twice, AD federation, a first sign-in through TOTP and a new password that lands in AD, refusals |
| `hardening` | [hardening/](hardening/) | The core services and OpenBao started from their real compose files work and are hardened |
| `images` | [images/](images/) | fabric's own images build from `packaging/docker-bake.hcl` with a default host's build inputs and pass the smoke test CI runs before publishing (decision 2.1.1.21) |
| `sandbox` | [sandbox/](sandbox/) | A full install from the .deb in a disposable systemd + Docker container (about 30 min; not in the default list) |

Not in `run-all.sh`: [host/](host/) (a subset of the sandbox checks on a real machine over SSH), [lab/](lab/) (DHCP on the Hyper-V lab's isolated network, manual 1.10.3.8; the joined campaign, 3.1.5.11) and [release/](release/) (what a release publishes: the apt repository, 1.3.1.2, and its key, 3.14.1.6).

| File | What |
|---|---|
| `run-all.sh` | Run suites, report PASS/FAIL per suite |
| `render.py` | The `render` suite |
| `nginx_check.sh` | The `nginx` suite |
| `zone_test.py` | The `zone` suite |
| `image_ref.py` | Print the validated, digest-pinned ref of one image (suites test exactly what fabric runs) |
| `entrypoints.yaml` | The entry-point inventory, generated by `scripts/docs/entrypoints.py` (manual 3.1.2.5): do not edit |
| `entrypoints-gaps.txt` | Entry points still missing a positive or negative test: the ratchet, which only shrinks (decision 2.1.1.46) |
| `entrypoints-reasons.yaml` | Settings whose value cannot be wrong (free text with no rule), each with why: they need no negative test (manual 3.1.2.5); reviewed like code |
