# 05 · Active Directory Abuse

Privilege escalation, lateral movement, persistence, and trust boundary abuse across Active Directory.

| Page | Focus |
|---|---|
| [AD ACL Abuse](ad-acl-abuse.md) | DACL/ACE abuse, Shadow Credentials, SPN Jacking, `noPac` |
| [GPO Abuse](gpo-abuse.md) | GPC/GPT enumeration, SharpGPOAbuse, pyGPOAbuse, manual XML/`GPT.INI`, ACL escalation |
| [AD Account Misconfigurations](ad-misconfigs.md) | UAC flags, LAPS, Pre-Windows 2000 access, MAQ |
| [Kerberos Ticket Attacks](kerberos-tickets.md) | Golden, Silver, Diamond, Sapphire, Platinum, Bronze Bit, PtT/OpTH, key extraction |
| [NTLM Relay Attacks](ntlm-relay.md) | Signing checks, Responder + `ntlmrelayx`, LDAP/ADCS/RPC/MSSQL relay, Coercer/PetitPotam |
| [SID History Abuse](sid-history.md) | Local/intra-domain `SIDHistory` injection, inter-forest `ExtraSIDs`, SID Filtering checks |
| [AD Persistence](ad-persistence.md) | Tiered AD persistence: Skeleton Key, DSRM, `AdminSDHolder`, `DCShadow`, WMI/Tasks |
| [Delegation Attacks](delegation.md) | Unconstrained, Constrained (`S4U`), and RBCD delegation |
| [ADCS Attacks](adcs.md) | Certificate template, ACL, CA, and NTLM relay attacks (`ESC1`–`ESC16`) |
| [AD FS Attacks](adfs.md) | Golden SAML, Silver SAML, DKM extraction, and AD FS persistence |
| [Azure AD / Entra ID Attacks](entra-id.md) | Token theft, PRT, Device Code/AiTM/Consent Grant, `MSOL_*`, `AZUREADSSOACC$`, Azure RBAC |
| [Cross-Forest Trusts](cross-forest-trusts.md) | Trust key attacks, `SIDHistory`, ExtraSids, PAM, and SQL links |
| [DNS Admin & ADIDNS Attacks](dns-admins.md) | `DnsAdmins` `ServerLevelPluginDll`, `mimilib.dll`, ADIDNS wildcard/WPAD |
| [Exchange Attacks](exchange.md) | `PrivExchange`, ProxyLogon/ProxyShell/ProxyNotShell, NTLM relay, GAL/EWS |
| [SCCM / MECM Attacks](sccm.md) | NAA (`CRED-*`), PXE (`ELEVATE-4`), Site Takeover (`TAKEOVER-*`), Site DB, AdminService/CMPivot |
