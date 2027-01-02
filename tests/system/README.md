# tests/system

Pure tests of `fabriclib/system/`, in the `settings` suite.

| File | What |
|---|---|
| `host_ram_gb_test.py` | The host's memory as setup measures it (`system/host_ram_gb`, 1.2.4.2.1): MemTotal rounded with the crash kernel's reservation counted in, so a 4 GB Ubuntu host is 4 (2.3.1.57); a Pi's 3.88 GiB is 4; 0 when MemTotal cannot be read |
| `list_endpoints_test.py` | Where a site's services are, for a product (`system/list_endpoints`, `fabricctl endpoints`; 1.3.3.5): each field from the settings and a real root certificate, a service not offered as null, no secret in the answer, the command's lines and `--json`, and what it refuses |
| `show_app_states_test.py` | `fabricctl status`'s proxied apps: each with its state, why it failed; none without apps (1.8.10.13) |
| `job_runs_test.py` | When fabric's scheduled jobs last ran (`system/job_runs`, `show_job_runs`, 1.8.9.NEW-job-runs): each outcome, a host just started, the certificate renewal's own record, a job not installed, systemd not answering |
