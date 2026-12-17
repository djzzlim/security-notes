# Username and Password

Use this checklist once you have a valid domain account. Start with read-only enumeration, then map permissions and attack paths.

## Checklist

- [ ] Validate credentials across protocols (`smb`, `ldap`, `winrm`, `rdp`) — see [NetExec (`nxc`)](netexec.md).
- [ ] Enumerate shares, users, groups, and password policy:
  ```bash
  nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --shares --users --groups --pass-pol
  ```
- [ ] Run [Kerberoasting](kerberoasting.md) (and check for `targetedKerberoast` if you have write rights).
- [ ] Collect [BloodHound](bloodhound.md) data (`--bloodhound`) to map attack paths.
- [ ] Check for [Delegation Attacks](delegation.md), [ADCS](adcs.md), LAPS, and [AD Account & Configuration Misconfigurations](ad-misconfigs.md):
  ```bash
  nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --find-delegation
  nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' -M adcs
  nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --laps
  ```
- [ ] Enumerate writable objects and ACLs with [BloodyAD](bloodyad.md) (`get writable --detail`) — see [AD ACL Abuse](ad-acl-abuse.md).
