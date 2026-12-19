# tests/ci

| File | What |
|---|---|
| `plan_suites_test.py` | Pure and a scratch git repository, in the `docs` suite: what each event runs, never less when unsure; the whole branch's changes (`scripts/ci/plan_suites.py`, 3.1.2.4) |
| `gate_suites_test.py` | Pure, in the `docs` suite: a skipped, cancelled, failed or light run never passes for `main` (`scripts/ci/gate_suites.py`, 3.1.2.4) |
| `logs_secret_free_test.py` | Pure, in the `docs` suite: the run's secrets found (password files, YAML secret values, not scripts), clean logs kept, a log holding a secret at any depth removed and the step failed (`scripts/ci/logs_secret_free.py`, 3.1.2.4) |
