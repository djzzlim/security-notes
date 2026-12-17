# No Credentials

Use this checklist when starting with zero credentials. Test cheap unauthenticated and guest access first.

## Checklist

- [ ] Check SMB signing, null sessions, and guest access:
  ```bash
  nxc smb <DC_IP>
  nxc smb <DC_IP> -u '' -p '' --shares
  nxc smb <DC_IP> -u 'guest' -p '' --shares --rid-brute
  ```
- [ ] Enumerate RPC/SMB null or guest sessions (`enum4linux-ng -A <DC_IP>`, `rpcclient <DC_IP> -U 'guest%'`) — see [SMB](../services/smb.md).
- [ ] Check anonymous LDAP binds (`nxc ldap <DC_IP> -u '' -p '' --users --groups`) — see [LDAP](../services/ldap.md).
- [ ] Collect usernames from SMB RID cycling, LDAP, SMTP, or public sources, then move to [Username - No Password](username-no-password.md).
