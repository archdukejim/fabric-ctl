# tests/setup/detach

Pure tests of `fabriclib/setup/detach/` (decision 2.1.2.26, manual 1.3.2.3), one per unit, in the `consent` suite;
systemd, the clock and the steps are stubbed. The sandbox suite and the installer test meet the real unit (a session
killed mid-work, then re-attached).

| File | What |
|---|---|
| `choose_start_test.py` | Follow the running unit; resume an unfinished run from its first unfinished step (STEPS' order); start over with `--restart`/`--file`/`--join`, after a finished run, or with no record |
| `read_run_test.py` | The run record read; a missing, damaged, non-mapping or id-less one reads as none |
| `write_run_test.py` | The run record atomic and 0600, a failed write leaving the old one whole |
| `write_handoff_test.py` | The hand-off file new and 0600 in a 0700 folder; an existing file, a planted symlink and a bad run id refused |
| `run_restore_test.py` | Restore from a backup's run: restored then set up with every step, `--approve` only for groups allowed before, a refusal ending the run, no second unpack after a restart |
| `read_handoff_test.py` | The secrets read and the file kept for the run (a restarted unit reads it again, 2.1.2.28); once gone, a loose mode, another owner, a symlink and bad content refused and removed |
| `unit_running_test.py` | `systemctl is-active` states read as running or not; no systemctl reads as not running |
| `can_detach_test.py` | Only a host booted with systemd, with `systemd-run`, detaches |
| `launch_worker_test.py` | `systemd-run` with `--collect`, the run's log and `setup --worker <run>`; only `SUDO_USER`/`SSH_CONNECTION` passed, no secret; a refusal named |
| `follow_run_test.py` | The log shown as it grows (a split character whole); the run's result as the exit status; Ctrl-C detaches (130); a killed unit or no log said |
| `hand_over_test.py` | Settings saved, secrets in the hand-off file only, run recorded, unit started and followed; a failed start leaves no secret; without systemd the steps run in the session |
| `run_carry_over_test.py` | The rest of setup's carry-over after the last step: the outcome kept for the finish, a refusal or a resumed run said with the command that finishes it, setup's result left alone |
| `resume_run_test.py` | A resume asks no questions but a needed secret (the invitation, the admin's password), keeps the options, the steps done and the services to restart; unattended without the password file refused |
| `run_worker_test.py` | The unit runs the recorded run's remaining steps with the handed-over secrets and no terminal; a unit killed mid-step (SIGTERM) and restarted carries on from that step with the secrets, then removes the hand-off (2.1.2.28); another run id, a finished run or refused secrets run nothing |
