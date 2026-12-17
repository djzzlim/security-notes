# AD Enumeration

Local Windows enumeration commands for an initial foothold, plus a reference matrix for remote protocol and tool-based enumeration.

## Local Context

```powershell
whoami
whoami /all
hostname
systeminfo
```

## Users and Groups

```powershell
net user
net localgroup
net group /domain
```

## Domain Context

```powershell
echo %USERDOMAIN%
echo %LOGONSERVER%
nltest /dsgetdc:<DOMAIN>
```

## Shares and Sessions

```powershell
net share
net session
```

## Remote Enumeration Reference

| Focus | Canonical Page |
|---|---|
| SMB shares, files, RID cycling | [SMB](../services/smb.md) |
| LDAP filters and attribute searches | [LDAP](../services/ldap.md) |
| Protocol enumeration & credential validation | [NetExec (`nxc`)](netexec.md) |
| Targeted LDAP/SAMR object & ACL reads | [BloodyAD](bloodyad.md) |
| Relationship collection & attack paths | [BloodHound & SharpHound](bloodhound.md) |
| Remote management (`winrm`, `rdp`, `ssh`) | [Remote Management](../lateral/remote-management.md) |

## Enumeration Questions

* Which accounts have remote-management access?
* Which groups have delegated rights over other objects?
* Are there writable shares, scripts, or service configurations?
* Are credentials or keys stored in readable locations?
* Is the domain integrated with cloud or federation services?
