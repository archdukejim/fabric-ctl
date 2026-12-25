# spikes/samba — the S0 spike (throwaway)

Answers the questions of manual 2.3.6.1.5 (Samba AD replacing 389-DS) with real containers. Never merged into
`src/` (global Rule 4); results are recorded in the manual (2.3.6.1.7).

Run in a Linux shell with Docker, from the repository root: since 2.1.1.99 on the build VM (manual 3.1.5.14).
Everything is named `s0-*` (containers, the network `s0net`, images `s0/*`) and kept in `/var/tmp/s0`; nothing else
is touched. `s0net` is `10.97.0.0/24` (`10.88.0.0/24` until 2026-12-20: that is the lab's own network, which the
build VM sits on).

| File | What |
|---|---|
| `common.sh` | Shared setup: passwords in 0600 files, credentials files, the hardened DC and BIND, a client container, clean-up |
| `dc/` | The DC image: Debian's `samba-ad-dc` on fabric's pinned Debian base; provisions once, sets the administrator's password from a file |
| `bind/` | fabric's BIND (9.20, uid 600) plus Samba's DLZ module, serving the AD zone from the DC's database |
| `q1-q2.sh` | Q1 (a hardened DC, minimum capabilities, re-run) and Q2 (BIND with DLZ: answers, signed updates, refusals) |
| `q4.sh` | Q4 (per-site delegation on an OU) and Q5 (child domains) |
| `ad-schema.py` | Schema sets as AD schema objects: fabric's (OIDs AD accepts, from fabric's UUID) and sudo's |
| `q7.sh` | Q7 (Keycloak with AD as its user store: sign-in, refusals, a password reset landing in AD) |
| `radius/` | Debian's FreeRADIUS (uid 610) with `ntlm_auth` and `eapol_test`: PEAP-MSCHAPv2 checked by AD through the DC's winbind |
| `q8.sh` | Q8 (PEAP for a person and a machine, refusals) |
| `client/` | Ubuntu 24.04 with SSSD, adcli and sudo: a Linux machine joining AD |
| `q9.sh` | Q9 (Linux join into the site's OU, identities with fabric's ids, Kerberos, access by group, sudo from AD) |
| `q11-populate.py`, `q11-migrate.py`, `q11.sh` | Q11 (a real 389-DS filled the way fabric fills it, migrated into AD and compared) |
| `q12.sh` | Q12 (a writable site DC cut off, changes on both sides, a conflict, reconnecting and converging) |
| `q15.sh` | Q15 (a site DC writable -> read-only -> writable under the same name) |
| `q14.sh`, `bind-same/` | Q14 (same-domain mode: fabric's records in AD's zone, TSIG refused there, ACME through a CNAME into BIND's own zone) |
| `q16.sh` | Q16 (per-site log-on rights from a GPO, enforced by SSSD; explicit and blanket overrides) |
| `admx.py`, `q13.sh` | Q13 (an ADMX/ADML parser and Registry.pol writer; a member applies the policy) |
| `q3-q6.sh` | Q3 (fabric's schema, a device and a network in AD) and Q6 (an RODC: replication, cached sign-in with the root DC down, refusals) |
| `q17.sh`, `upn-pass.py` | Q17 (a sign-in suffix on a domain that exists: Kerberos, SMB, a Linux member, Keycloak, PEAP; the pass over people run twice; manual 2.1.6.123.6) |
| `q18.sh`, `bind-trust/` | Q18 (two domains under a shared root, the lab trusting the LAN one way: what crosses the trust, and its removal; manual 2.1.6.123.8) |
| `q19.sh` | Q19 (a password's hash carried from an old domain onto the same person in a new one: NTLM, Kerberos, and what a first sign-in repairs; manual 2.1.9.30) |
| `q20.sh`, `bind-q20/` | Q20 (what same-domain mode's design rests on: file zones beneath the DLZ zone, a split network, lego and certbot through the ACME alias, the publisher's writes and a member's refusal; manual 1.4.1.15.5) |

```bash
sudo bash spikes/samba/q1-q2.sh
```

```bash
sudo bash spikes/samba/q4.sh
```

```bash
sudo bash spikes/samba/q3-q6.sh
```

```bash
sudo bash spikes/samba/q7.sh
```

```bash
sudo bash spikes/samba/q8.sh
```

```bash
sudo bash spikes/samba/q9.sh
```

```bash
sudo bash spikes/samba/q11.sh
```

```bash
sudo bash spikes/samba/q17.sh
```

```bash
sudo bash spikes/samba/q18.sh
```

```bash
sudo bash spikes/samba/q19.sh
```

```bash
sudo bash spikes/samba/q20.sh
```
