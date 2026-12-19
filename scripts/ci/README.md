# scripts/ci

| File | What |
|---|---|
| `plan_suites.py` | What a run of `suites.yml` needs: suites, architectures, sandbox, by event and branch (manual 3.1.2.4, 2.1.1.113) |
| `gate_suites.py` | `suites.yml`'s last job: every planned job succeeded, and for `main` the plan was the full set (the check `ready for main`) |
| `logs_secret_free.py` | Before CI keeps the sandbox's logs: removes any log holding a secret of the run and fails the step (manual 3.1.2.4) |
