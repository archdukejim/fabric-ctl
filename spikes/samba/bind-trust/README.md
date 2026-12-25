# spikes/samba/bind-trust

Spike Q18 (manual 2.1.6.123.8), throwaway: the BIND of one of two domains tied by a trust.

| File | What |
|---|---|
| `named.conf` | This domain's AD zone through DLZ, and the other domain's zone forwarded to its BIND; `q18.sh` fills in the other domain's name and address |
