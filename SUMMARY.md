# Summary

## Start Here

* [Security Notes](README.md)
* [How to Use These Notes](start-here/how-to-use-these-notes.md)
* [Note Template](start-here/note-template.md)

## Methodology

* [Overview](methodology/README.md)
* [Engagement Workflow](methodology/engagement-workflow.md)

## Scanning

* [Reconnaissance](scanning/reconnaissance.md)
* [Nmap](scanning/nmap.md)

## Services

* [SMB (Port 445)](services/smb.md)
* [LDAP (Port 389 / 636)](services/ldap.md)
* [NFS (Port 2049)](services/nfs.md)
* [HTTP (Port 80 / 443)](services/http.md)
* [MSSQL (Port 1433)](services/mssql.md)
* [FTP (Port 21)](services/ftp.md)
* [SSH (Port 22)](services/ssh.md)
* [WinRM (Port 5985 / 5986)](services/winrm.md)
* [DNS (Port 53)](services/dns.md)
* [POP3 / IMAP (Port 110 / 143 / 993 / 995)](services/pop3-imap.md)
* [RPC (Port 111 / 135)](services/rpc.md)
* [NetBIOS (Port 137 / 138)](services/netbios.md)
* [SNMP (Port 161 / 162)](services/snmp.md)
* [Oracle TNS (Port 1521)](services/oracle-tns.md)
* [MQTT (Port 1883)](services/mqtt.md)
* [MySQL (Port 3306)](services/mysql.md)
* [RDP (Port 3389)](services/rdp.md)
* [IPMI (Port 623 UDP)](services/ipmi.md)
* [Redis (Port 6379)](services/redis.md)
* [Webmin (Port 10000)](services/webmin.md)
* [Jenkins (Port 8080)](services/jenkins.md)

## Active Directory

* [01 · Methodology & Enumeration](ad/README.md)
  * [AD Methodology](ad/methodology.md)
  * [AD Enumeration](ad/enumeration.md)
  * [AD LDAP Search Queries](ad/ldap-queries.md)
  * [Linux in Active Directory](ad/linux-in-ad.md)
* [02 · Authentication & Credentials](ad/auth-credentials.md)
  * [No Credentials](ad/no-credentials.md)
  * [Username - No Password](ad/username-no-password.md)
  * [Username and Password](ad/username-and-password.md)
  * [Kerberos Authentication](ad/kerberos.md)
* [03 · Tools](ad/tools.md)
  * [NetExec (nxc)](ad/netexec.md)
  * [BloodyAD](ad/bloodyad.md)
  * [BloodHound & SharpHound](ad/bloodhound.md)
    * [BloodHound Cypher Queries](ad/bloodhound-cypher.md)
* [04 · Initial Access](ad/initial-access.md)
  * [AS-REP Roasting](ad/asreproasting.md)
  * [Kerberoasting](ad/kerberoasting.md)
  * [Password Spraying](ad/password-spraying.md)
* [05 · Active Directory Abuse](ad/ad-abuse.md)
  * [AD ACL Abuse](ad/ad-acl-abuse.md)
    * [GPO Abuse](ad/gpo-abuse.md)
  * [AD Account Misconfigurations](ad/ad-misconfigs.md)
  * [Kerberos Ticket Attacks](ad/kerberos-tickets.md)
  * [NTLM Relay Attacks](ad/ntlm-relay.md)
  * [SID History Abuse](ad/sid-history.md)
  * [AD Persistence](ad/ad-persistence.md)
  * [Delegation Attacks](ad/delegation.md)
    * [Unconstrained & Constrained Delegation](ad/delegation-unconstrained-constrained.md)
    * [Resource-Based Constrained Delegation (RBCD)](ad/delegation-rbcd.md)
  * [ADCS Attacks](ad/adcs.md)
    * [ADCS Template & ACL Abuses](ad/adcs-templates.md)
    * [ADCS Relay & CA Server Attacks](ad/adcs-relay-and-ca.md)
  * [AD FS Attacks](ad/adfs.md)
  * [Azure AD / Entra ID Attacks](ad/entra-id.md)
  * [Cross-Forest Trusts](ad/cross-forest-trusts.md)
  * [DNS Admin & ADIDNS Attacks](ad/dns-admins.md)
  * [Exchange Attacks](ad/exchange.md)
  * [SCCM / MECM Attacks](ad/sccm.md)

## Lateral Movement

* [Overview](lateral/README.md)
* [Pass-the-Hash](lateral/pass-the-hash.md)
* [Remote Management & Execution](lateral/remote-management.md)
* [RMM, Deployment & WSUS Abuse](lateral/rmm-and-wsus.md)

## Persistence

* [Overview](persistence/README.md)

## Windows PrivEsc

* [Overview](windows-privesc/README.md)
* [Checklist](windows-privesc/checklist.md)
* [Tokens & Potato Attacks](windows-privesc/tokens-and-potatoes.md)
* [Credential Dumping](windows-privesc/credential-dumping.md)
* [Local PrivEsc](windows-privesc/local-privesc.md)
* [WMI Attacks](windows-privesc/wmi-attacks.md)
* [Privileged Group Abuses](windows-privesc/group-abuses.md)
* [UAC Abuse](windows-privesc/uac-abuse.md)

## Linux PrivEsc

* [Overview](linux-privesc/README.md)
* [Checklist](linux-privesc/checklist.md)

## Password Cracking

* [Kerberos](password-cracking/kerberos.md)
* [NTLM](password-cracking/ntlm.md)

## Pivoting & Tunnelling

* [SSH](forwarding/ssh.md)
* [Chisel](forwarding/chisel.md)
* [Ligolo-ng](forwarding/ligolo-ng.md)

## Lab Notes

* [Overview](lab-notes/README.md)
* [Lab Note Template](lab-notes/lab-note-template.md)
