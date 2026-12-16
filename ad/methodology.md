# AD Methodology

Back to [Active Directory](README.md)

Use this as a checklist, not a fixed script. The order changes with the access you have and the rules of engagement.

| Step | Action |
|---|---|
| 1 | Full TCP scan and targeted service scans with [Nmap](../scanning/nmap.md) |
| 2 | Enumerate SMB, LDAP, and other exposed services |
| 3 | Collect usernames with RID cycling, LDAP, SMB, SMTP, or public sources |
| 4 | Check for AS-REP roasting when you have usernames |
| 5 | Check for Kerberoasting with any valid domain account |
| 6 | Review readable shares and look for credentials, scripts, and backups |
| 7 | Test password policy before any spraying |
| 8 | Validate credentials against SMB, LDAP, WinRM, MSSQL, and RDP |
| 9 | Use BloodHound or LDAP ACL checks to find privilege paths |
| 10 | Check ADCS, delegation, LAPS, GPP, and machine account quota |
| 11 | Escalate locally or through directory permissions |
| 12 | Move laterally only when required and authorized |
| 13 | Collect evidence, clean up changes, and document the path |

## Access-Based Pages

* [No Credentials](no-credentials.md)
* [Username - No Password](username-no-password.md)
* [Username and Password](username-and-password.md)

## References

* [SMB](../services/smb.md)
* [LDAP](../services/ldap.md)
* [Services](../services/README.md)
* [BloodyAD](bloodyad.md)
* [Initial Attacks](../initial-attacks/README.md)
