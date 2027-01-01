# spikes

Throwaway spikes that answer a design question before the design is complete (global Rule 4). Never merged into
`src/`; their outcomes are recorded in Volume 2.

| Path | What |
|---|---|
| [samba/](samba/) | The S0 spike: Samba AD replacing 389-DS (manual 2.3.6.1) |
| [kerberos-sso/](kerberos-sso/) | Spike K1: Kerberos sign-in to Keycloak with a keytab from fabric's Samba DC (manual 2.3.6.2.8) |
| [postgres-nginx/](postgres-nginx/) | 2.1.9.14's question: Postgres replicating between sites through nginx's stream proxy, never on the host (manual 2.3.6.1.25) |
| [dns-filter/](dns-filter/) | 2.1.12.3's spike: BIND 9.20 as the filtering resolver — AdGuard's lists converted to RPZ, groups as chained views, DoT, safe search (manual 2.3.12.1.16) |
| [stepca-cert-listing/](stepca-cert-listing/) | 2.1.5.13's question: how fabric lists the certificates Step-CA issues itself (ACME, SCEP, 802.1X machines) (manual 2.3.5.5) |
| [dns-engine/](dns-engine/) | 2.1.1.49's open question: BIND in front with AdGuard Home behind it as the list matcher, driven through its API, against BIND alone with the lists merged (manual 2.3.1.18) |
| [keycloak-realm/](keycloak-realm/) | Spike Q21: Keycloak's whole realm carried without its users: the export beside a running server, what it holds, the import and fabric's convergence after it (manual `2.3.6.33`) |
| [keycloak-rekey/](keycloak-rekey/) | Spike Q22: a carried person's Kerberos keys made at their first sign-in, by a sign-in step of fabric's own in Keycloak, built with `javac` alone (manual `2.3.6.34`) |
