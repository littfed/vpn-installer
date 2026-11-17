# 02: Docker Compose Service and Firewall for AWG 3.1

**What to build:** Standardize the container service in `templates/docker-compose.yml` to `amnezia-awg2` using `amneziawg-tools v3.1+`, configure proper device mounts (`/dev/net/tun`, `/lib/modules`), verify UFW / iptables forwarding rules for the AWG port, and update `scripts/doctor.py` assertions.

**Blocked by:** 01

**Status:** resolved

- [x] Update `templates/docker-compose.yml` to use `container_name: amnezia-awg2` (or maintain backward compatibility container naming).
- [x] Mount `/lib/modules` and `/dev/net/tun` with `NET_ADMIN` and `SYS_MODULE` capabilities.
- [x] Verify `scripts/firewall-setup.sh` opens the AWG 3.1 listen port (UDP 48291 or configured port) and sets up NAT MASQUERADE for `10.8.0.0/16`.
- [x] Update `scripts/doctor.py` to check for `amnezia-awg2` container, `awg0` interface, and verify `HeaderProtectionKey` presence in runtime `awg show` / `awg0.conf`.
