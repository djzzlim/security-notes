# Cheatsheets

Back to [Security Notes](../README.md)

Reference material for common environments. Commands use placeholders and should be adapted to the authorized scope.

| Page | Use it for |
|---|---|
| [Linux](linux.md) | Local enumeration, sudo, services, and file permissions |
| [Windows and Active Directory](windows-ad.md) | Identity, shares, sessions, and domain enumeration |
| [NetExec](netexec.md) | SMB, LDAP, MSSQL, SSH, WinRM, FTP, and AD module reference |
| [BloodyAD](bloodyad.md) | LDAP/SAMR attribute reads and Active Directory permission abuse |
| [Web](web.md) | Content discovery, authentication, and common application checks |
| [SMB, LDAP, and NFS](smb-ldap-nfs.md) | SMB enumeration workflow, share browsing, LDAP binds, and NFS exports |

## Placeholder convention

```text
<TARGET_IP>     Target address
<TARGET_HOST>   Hostname or URL
<DOMAIN>        Directory or AD domain
<USERNAME>      Account name
<PASSWORD>      Password or secret
<PATH>          Local or remote path
```

## Reminder

A command is not a finding. Record the output, explain what it means, and state the next action.
