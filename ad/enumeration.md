# AD Enumeration

Back to [Active Directory](README.md) | Related: [AD Methodology](methodology.md) | [SMB](../services/smb.md) | [LDAP](../services/ldap.md) | [BloodyAD](bloodyad.md)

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

## SMB Enumeration

See [SMB](../services/smb.md) for share, file, and RID enumeration.

```bash
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --shares
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --users
```

## LDAP Enumeration

See [LDAP](../services/ldap.md) for `ldapsearch` filters and attribute searches.

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --users
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --groups
```

## Protocol Pages

For protocol coverage, authentication methods, modules, and credential operations, see [SMB](../services/smb.md) and [LDAP](../services/ldap.md).

## BloodyAD

For targeted LDAP/SAMR reads and permission abuse, see [BloodyAD](bloodyad.md). It includes the `GenericWrite` to RBCD example and the follow-up S4U2Proxy step.

## Remote Management

Use only with valid authorization and the correct account privileges.

```bash
nxc winrm <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc rdp <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
```

## Enumeration Questions

* Which accounts have remote-management access?
* Which groups have delegated rights over other objects?
* Are there writable shares, scripts, or service configurations?
* Are credentials or keys stored in readable locations?
* Is the domain integrated with cloud or federation services?
