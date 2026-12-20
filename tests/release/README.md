# tests/release

Checks of what a release publishes. The `apt` job of `package.yml` runs the repository's and the key's before it publishes, and its
`deb` job the install's on every build; by hand, on the build VM
`g23-vm-dev-1` (manual 3.14.1, 3.1.5.14), as root for Docker.

| File | What |
|---|---|
| `apt_key_test.sh` | The apt repository's `public.key` (the published one, or a file): one key, fingerprint `9946C724…E6E73230`, its primary user ID fabric-ctl's (2.1.3.5, 3.14.1.6), the old open-fabric one not primary and revoked. Fails on the published key until the owner's rename has been published |
| `apt_repo_test.sh` | The apt repository (1.3.1.2, 2.1.3.7), built from small packages and a throwaway key: every release listed, the names hosts accepted unchanged, the candidate in `testing` only; a missing release, one of another version, a repeated version and a file that is no package stop the publish. Then used by apt in clean Ubuntu 22.04, 24.04 and 26.04. Needs docker, gpg and `apt-utils` |
| `install_deb_test.sh` | apt takes the built package on Ubuntu 22.04, 24.04 and 26.04, up to date and with updates waiting, and removes nothing but `systemd-timesyncd`, which `chrony` replaces (2.1.3.NEW-conflicts-timesyncd). Simulated, against Ubuntu's archive: needs docker and the internet |
| `apt_repo_client.sh` | The host's side of it, run in each container with no network: an older release by number, the pin, no pin, a changed index and another key's signature refused |
