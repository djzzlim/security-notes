# No Credentials

Back to [Active Directory](README.md) | Related: [AD Methodology](methodology.md)

Start with unauthenticated access. Null and guest sessions are uncommon but cheap to test.

## SMB

```bash
nxc smb <DC_IP>
nxc smb <DC_IP> -u '' -p ''
nxc smb <DC_IP> -u 'guest' -p ''
nxc smb <DC_IP> -u 'guest' -p '' --shares
nxc smb <DC_IP> -u 'guest' -p '' --rid-brute
```

## Enumeration

```bash
enum4linux-ng -A <DC_IP>
rpcclient <DC_IP> -U 'guest%'
```

At the `rpcclient` prompt:

```text
lookupnames <USERNAME>
lookupsids <SID>
```

## LDAP

```bash
nxc ldap <DC_IP> -u '' -p '' --users
nxc ldap <DC_IP> -u '' -p '' --groups
```

## Next

* Use collected usernames for [AS-REP Roasting](../initial-attacks/asreproasting.md).
* Check share access in [SMB](../services/smb.md).
