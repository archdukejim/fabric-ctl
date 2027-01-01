# Volume 3 — Installation

Installing, upgrading, building and releasing fabric, and maintaining its host. Chapter 3.C installs what chapter 1.C designs.

## 3.1 The product, and how it is built and released

- [3.1.1 Manual test plan](3.1.1-manual-test-plan.md)
- [3.1.2 Automated tests](3.1.2-automated-tests.md)
- [3.1.3 The web UI's dev preview](3.1.3-dev-preview.md)
- [3.1.4 Working on fabric](3.1.4-working-on-fabric.md)
- [3.1.5 The Hyper-V test lab on gaming-23](3.1.5-hyperv-lab.md)

## 3.2 Architecture and the host

- [3.2.1 Requirements and settings](3.2.1-requirements.md)
- [3.2.2 Docker from the Ubuntu archive](3.2.2-docker-from-ubuntu.md)
- [3.2.3 Deployed structure](3.2.3-deployed-structure.md)
- [3.2.4 Reinstall, uninstall and restore](3.2.4-reinstall-uninstall.md)

## 3.3 fabricctl, setup and fabric-agent

- [3.3.1 Running setup](3.3.1-running-setup.md)
- [3.3.2 After setup: CA certificates, the login kit, systemd](3.3.2-after-setup.md)
- [3.3.3 Setup steps](3.3.3-setup-steps.md)
- [3.3.4 Rebuilding a host](3.3.4-rebuilding.md)
- [3.3.5 Moving to 0.8.0](3.3.5-moving-to-080.md)
- [3.3.6 Web-guided setup](3.3.6-web-guided-setup.md)
  - 3.3.6.1 Start Guided in the browser
  - 3.3.6.2 Run Guided in the terminal instead
  - 3.3.6.3 Clear what a killed setup left
  - 3.3.6.4 Build and test the setup site
- 3.3.7 Backups — nothing to install: the schedule installs its own timer (4.3.7.2); see 1.3.7

## 3.4 DNS: BIND

Nothing here yet — nothing to install on its own: see [1.4](../volume_1_description_and_architecture/README.md).

## 3.5 Certificates: Step-CA

- [3.5.1 Generating the PKI before install](3.5.1-pki-before-install.md)
- [3.5.2 Subordinate CAs and nested layouts](3.5.2-subordinate-ca.md)

## 3.6 Identity: the directory and sign-in

Nothing here yet — nothing to install on its own: see [1.6](../volume_1_description_and_architecture/README.md).

## 3.7 Secrets: OpenBao

Nothing here yet — nothing to install on its own: see [1.7](../volume_1_description_and_architecture/README.md).

## 3.8 The web UI

- [3.8.1 Cockpit behind fabric's web server](3.8.1-cockpit-proxy.md)
- 3.8.9 Console read cache — nothing to install: see [1.8.9](../volume_1_description_and_architecture/1.8.9-console-read-cache.md)
- [3.8.10 Proxied apps](3.8.10-proxied-apps.md)

## 3.9 Federation

- [3.9.1 Joining an existing fabric](3.9.1-joining.md)
- 3.9.9 Connected fabrics — nothing to install until 0.12.0 builds it: see [1.9.9](../volume_1_description_and_architecture/1.9.9-connected-fabrics.md)

## 3.10 DHCP: Kea

Nothing here yet — nothing to install on its own: see [1.10](../volume_1_description_and_architecture/README.md).

## 3.11 802.1X: FreeRADIUS

Nothing here yet — nothing to install on its own: see [1.11](../volume_1_description_and_architecture/README.md).

## 3.12 The DNS filter

Nothing here yet — nothing to install on its own: see [1.12](../volume_1_description_and_architecture/README.md).

## 3.13 Time: chrony

Nothing here yet — nothing to install on its own: see [1.13](../volume_1_description_and_architecture/README.md).

## 3.14 Container images

- [3.14.1 Building fabric's images](3.14.1-building-images.md)

## 3.15 Log forwarding: Fluent Bit

Nothing here yet — nothing to install on its own: see [1.15](../volume_1_description_and_architecture/README.md).

## 3.16 Disk encryption

- [3.16.1 Disk encryption with a security key or USB stick](3.16.1-disk-encryption.md)

## 3.17 The function reference

Nothing here yet — nothing to install on its own: see [1.17](../volume_1_description_and_architecture/README.md).

## 3.18 STIG compliance

Nothing here yet — nothing to install on its own: see [1.18](../volume_1_description_and_architecture/README.md). Loading DISA's GPO package and the fabric host's own STIG step, if chosen (2.1.18.15), will be installed and operated from here and 4.18.
