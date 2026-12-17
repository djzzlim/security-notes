# AD LDAP Search Queries

Raw LDAP filters, attribute queries, UAC bitmasks, and tool-specific syntax for Active Directory enumeration (`ldapsearch`, `bloodyAD`, `nxc`, `impacket-*`, `PowerView`, `windapsearch`, `ldapdomaindump`, `certipy`).

---

## 1. LDAP Basics & Syntax

### Filter Syntax

```text
(attribute=value)           # Exact match
(attribute=*)               # Attribute exists (present)
(!(attribute=*))            # Attribute does NOT exist
(attribute=*partial*)       # Substring / wildcard match
(&(filter1)(filter2))       # AND
(|(filter1)(filter2))       # OR
(!(filter))                 # NOT
```

### Search Scopes

| Scope | `ldapsearch` Flag | Meaning |
|---|---|---|
| `base` | `-s base` | Only the base DN object |
| `one` | `-s one` | One level below base DN |
| `sub` | `-s sub` | Entire subtree (default) |

### Common Base DNs

```text
DC=<DOMAIN>,DC=<TLD>                                                    # Domain root
CN=Users,DC=<DOMAIN>,DC=<TLD>                                           # Default users container
CN=Computers,DC=<DOMAIN>,DC=<TLD>                                       # Default computers container
OU=<OU_NAME>,DC=<DOMAIN>,DC=<TLD>                                       # Custom OU
CN=Schema,CN=Configuration,DC=<DOMAIN>,DC=<TLD>                         # Schema partition
CN=Configuration,DC=<DOMAIN>,DC=<TLD>                                   # Configuration partition
CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<TLD> # ADCS objects
```

### `ldapsearch` Base Command

```bash
ldapsearch \
  -H ldap://<DC_IP> \             # or ldaps://<DC_IP>:636
  -D '<USERNAME>@<DOMAIN>' \      # bind DN
  -w '<PASSWORD>' \               # bind password
  -b 'DC=<DOMAIN>,DC=<TLD>' \     # search base
  -s sub \                        # scope
  '(filter)' \                    # LDAP filter
  attr1 attr2                     # attributes to return (blank = all)
```

---

## 2. Authentication Modes

```bash
# Simple bind (cleartext — use ldaps://<DC_IP>:636 in production)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' -b 'DC=<DOMAIN>,DC=<TLD>' '(filter)'

# SASL / GSSAPI (Kerberos TGT)
export KRB5CCNAME=<CCACHE_FILE>
ldapsearch -H ldap://<DC_IP> -Y GSSAPI -b 'DC=<DOMAIN>,DC=<TLD>' '(filter)'

# Pass-the-Hash via NTLM (requires ldap3/Python tooling — not native ldapsearch)
bloodyAD -u '<USERNAME>' -H ':<NT_HASH>' -d '<DOMAIN>' --host <DC_IP> get ...

# Kerberos via bloodyAD
bloodyAD -u '<USERNAME>' -k -d '<DOMAIN>' --host <DC_IP> get ...

# Null / anonymous bind (see Section 20)
ldapsearch -H ldap://<DC_IP> -x -b 'DC=<DOMAIN>,DC=<TLD>' '(filter)'
```

---

## 3. User Enumeration

```bash
# All users
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(objectClass=user)' \
  sAMAccountName displayName mail description userAccountControl memberOf pwdLastSet lastLogon

# All user attributes for a specific account (no attribute list = return all)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(sAMAccountName=<TARGET_USER>)'
```

```text
# Enabled users only (exclude UAC bit 0x2 = ACCOUNTDISABLE)
(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))

# Users with description field set (often contains passwords)
(&(objectClass=user)(description=*))

# Passwords that never expire (UAC 0x10000 = DONT_EXPIRE_PASSWORD)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))

# Password not required (UAC 0x20 = PASSWD_NOTREQD)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))

# Locked out users (UAC 0x10 = LOCKOUT)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=16))

# Stale/dormant users (lastLogonTimestamp older than 90 days)
# FILETIME = (current_epoch - 90*86400) * 10000000 + 116444736000000000
(&(objectClass=user)(lastLogonTimestamp<=<FILETIME_90_DAYS_AGO>))

# Find user by username, email, or display name
(&(objectClass=user)(sAMAccountName=<TARGET_USER>))
(&(objectClass=user)(mail=<TARGET_USER>@<DOMAIN>))
(&(objectClass=user)(displayName=*<NAME>*))

# Direct group membership
(&(objectClass=user)(memberOf=CN=Domain Admins,CN=Users,DC=<DOMAIN>,DC=<TLD>))

# Recursive (nested groups) via LDAP_MATCHING_RULE_IN_CHAIN
(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=<DOMAIN>,DC=<TLD>))

# Users with SID History (migration artifacts / privilege escalation)
(&(objectClass=user)(sIDHistory=*))
```

```powershell
# PowerView: stale users
Get-DomainUser -LDAPFilter '(lastLogonTimestamp<=<TIMESTAMP>)' | Select-Object samaccountname, lastlogontimestamp
```

---

## 4. Computer Enumeration

```bash
# All computers
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(objectClass=computer)' \
  sAMAccountName dNSHostName operatingSystem operatingSystemVersion lastLogon

# Domain Controllers via bloodyAD (primaryGroupID=516)
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(primaryGroupID=516)' --attr dNSHostName,operatingSystem
```

```text
# Domain Controllers (UAC 0x2000 = SERVER_TRUST_ACCOUNT or primaryGroupID=516)
(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))
(&(objectClass=computer)(primaryGroupID=516))

# Read-Only Domain Controllers (RODC, primaryGroupID=521)
(&(objectClass=computer)(primaryGroupID=521))

# Computers by OS (servers, workstations, legacy/unpatched)
(&(objectClass=computer)(operatingSystem=*Server*))
(&(objectClass=computer)(operatingSystem=*Windows 10*))
(&(objectClass=computer)(operatingSystem=*Windows 11*))
(&(objectClass=computer)(operatingSystem=*2008*))
(&(objectClass=computer)(operatingSystem=*XP*))

# Stale enabled computer accounts (> 90 days)
(&(objectClass=computer)(lastLogonTimestamp<=<FILETIME_90_DAYS_AGO>)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
```

---

## 5. Group Enumeration

```bash
# All groups
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(objectClass=group)' \
  sAMAccountName description member
```

```text
# Direct group members (return: member attribute)
(&(objectClass=group)(sAMAccountName=Domain Admins))

# All users transitively in a group
(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=<DOMAIN>,DC=<TLD>)

# Groups that a user belongs to (direct & recursive)
(&(objectClass=group)(member=CN=<TARGET_USER>,CN=Users,DC=<DOMAIN>,DC=<TLD>))
(member:1.2.840.113556.1.4.1941:=CN=<TARGET_USER>,CN=Users,DC=<DOMAIN>,DC=<TLD>)

# Groups with no members (zombie groups)
(&(objectClass=group)(!(member=*)))

# High-value / privileged groups (quick check)
(&(objectClass=group)(|(sAMAccountName=Domain Admins)(sAMAccountName=Enterprise Admins)(sAMAccountName=Schema Admins)(sAMAccountName=Administrators)(sAMAccountName=Account Operators)(sAMAccountName=Backup Operators)(sAMAccountName=Print Operators)(sAMAccountName=Server Operators)(sAMAccountName=Group Policy Creator Owners)))
```

---

## 6. Domain / Forest Enumeration

```bash
# Domain info & password/MAQ attributes
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' -s base '(objectClass=*)' \
  defaultNamingContext dnsRoot name objectSid ms-DS-MachineAccountQuota \
  lockoutThreshold maxPwdAge minPwdAge minPwdLength pwdHistoryLength

# MachineAccountQuota via ldapsearch & bloodyAD
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' -s base '(objectClass=*)' ms-DS-MachineAccountQuota
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get object 'DC=<DOMAIN>,DC=<TLD>' --attr ms-DS-MachineAccountQuota

# Domain Functional Level (0=2000, 1=2003 Mixed, 2=2003, 3=2008, 4=2008R2, 5=2012, 6=2012R2, 7=2016)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' -s base '(objectClass=*)' msDS-Behavior-Version

# Forest partitions
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Partitions,CN=Configuration,DC=<DOMAIN>,DC=<TLD>' '(objectClass=crossRef)' \
  nCName dnsRoot netBIOSName
```

---

## 7. Privileged Accounts & Groups

```bash
# Users with AdminCount=1 (protected by AdminSDHolder)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(&(objectClass=user)(adminCount=1))' \
  sAMAccountName memberOf userAccountControl
```

```text
# Service accounts (common naming patterns)
(&(objectClass=user)(|(sAMAccountName=svc_*)(sAMAccountName=*service*)(sAMAccountName=*svc*)))

# Accounts marked NOT_DELEGATED (UAC 0x100000)
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=1048576))
```

---

## 8. SPNs & Kerberoastable Accounts

```bash
# All enabled accounts with SPNs (excluding krbtgt)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(&(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' \
  sAMAccountName servicePrincipalName memberOf pwdLastSet

# High-value Kerberoastable (adminCount=1 with SPN)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(&(objectClass=user)(servicePrincipalName=*)(adminCount=1)(!(sAMAccountName=krbtgt)))' \
  sAMAccountName servicePrincipalName

# bloodyAD
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(&(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))' \
  --attr sAMAccountName,servicePrincipalName

# Impacket GetUserSPNs (enumerate + request TGS)
impacket-GetUserSPNs '<DOMAIN>/<USERNAME>:<PASSWORD>' -dc-ip <DC_IP> -request -outputfile <KERBEROAST_OUTPUT>
```

---

## 9. AS-REP Roastable Accounts

```bash
# Accounts with Kerberos pre-auth disabled (UAC 0x400000 = DONT_REQUIRE_PREAUTH)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' \
  sAMAccountName userAccountControl

# bloodyAD
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  --attr sAMAccountName

# Impacket GetNPUsers (authenticated & unauthenticated with userlist)
impacket-GetNPUsers '<DOMAIN>/<USERNAME>:<PASSWORD>' -dc-ip <DC_IP> -request -format hashcat -outputfile <ASREP_OUTPUT>
impacket-GetNPUsers '<DOMAIN>/' -usersfile <USERS_FILE> -no-pass -dc-ip <DC_IP>
```

---

## 10. Password Policy & Lockout

```bash
# Default domain password policy
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' -s base '(objectClass=*)' \
  minPwdLength maxPwdAge minPwdAge pwdHistoryLength lockoutThreshold lockoutDuration lockoutObservationWindow

nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --pass-pol

# Fine-Grained Password Policies (PSOs)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Password Settings Container,CN=System,DC=<DOMAIN>,DC=<TLD>' \
  '(objectClass=msDS-PasswordSettings)' \
  name msDS-MinimumPasswordLength msDS-LockoutThreshold msDS-PSOAppliesTo \
  msDS-PasswordSettingsPrecedence msDS-PasswordReversibleEncryptionEnabled

bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(objectClass=msDS-PasswordSettings)' \
  --attr name,msDS-MinimumPasswordLength,msDS-LockoutThreshold,msDS-PSOAppliesTo \
  --base 'CN=Password Settings Container,CN=System,DC=<DOMAIN>,DC=<TLD>'
```

---

## 11. Trust Relationships

```bash
# All domain trusts & SID filtering check
# trustDirection: 1=Inbound, 2=Outbound, 3=Bidirectional
# trustType: 1=Downlevel, 2=Uplevel (AD), 3=MIT Kerberos, 4=DCE
# trustAttributes: 0x8=Forest Trust, 0x20=External, 0x4=Quarantined (SID Filtering)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=System,DC=<DOMAIN>,DC=<TLD>' '(objectClass=trustedDomain)' \
  name trustDirection trustType trustAttributes flatName
```

---

## 12. ACL / DACL Queries

```bash
# Raw nTSecurityDescriptor via ldapsearch
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(sAMAccountName=<TARGET_USER>)' nTSecurityDescriptor

# Parsed ACL view via bloodyAD
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get object '<TARGET_USER>' --attr nTSecurityDescriptor

# Who has rights over a specific object (Impacket dacledit)
impacket-dacledit -action read -target '<TARGET_USER>' -dc-ip <DC_IP> '<DOMAIN>/<USERNAME>:<PASSWORD>'
impacket-dacledit -action read -target-dn 'DC=<DOMAIN>,DC=<TLD>' -dc-ip <DC_IP> '<DOMAIN>/<USERNAME>:<PASSWORD>'
```

```powershell
# PowerView human-readable ACLs
Get-DomainObjectAcl -Identity '<TARGET_USER>' -ResolveGUIDs | Where-Object {
  $_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteOwner|WriteDACL|WriteProperty'
}
Find-InterestingDomainAcl -ResolveGUIDs | Where-Object {
  $_.IdentityReferenceName -notmatch 'SYSTEM|Domain Admins|Enterprise Admins|Administrator'
}
```

---

## 13. ADCS / PKI Queries

```bash
# List all certificate templates
# msPKI-Certificate-Name-Flag = 1 -> ENROLLEE_SUPPLIES_SUBJECT (ESC1)
# msPKI-Enrollment-Flag = 2 -> PEND_ALL_REQUESTS (manager approval)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<TLD>' \
  '(objectClass=pKICertificateTemplate)' \
  name displayName msPKI-Certificate-Name-Flag msPKI-Enrollment-Flag \
  msPKI-RA-Signature pKIExtendedKeyUsage msPKI-Certificate-Application-Policy

# List Enrollment Services (CAs)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<TLD>' \
  '(objectClass=pKIEnrollmentService)' name dNSHostName certificateTemplates cACertificate flags

# NTAuthCertificates (Trusted CA certs)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<TLD>' \
  -s base '(objectClass=*)' cACertificate

# Vulnerable templates via certipy
certipy find -u '<USERNAME>@<DOMAIN>' -p '<PASSWORD>' -dc-ip <DC_IP> -vulnerable -stdout
```

---

## 14. LAPS

```bash
# Check if LAPS v1 / v2 schema extension is deployed
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Schema,CN=Configuration,DC=<DOMAIN>,DC=<TLD>' '(name=ms-Mcs-AdmPwd)' name
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Schema,CN=Configuration,DC=<DOMAIN>,DC=<TLD>' '(name=msLAPS-Password)' name

# Read LAPS passwords (v1 & v2)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(&(objectClass=computer)(ms-Mcs-AdmPwd=*))' \
  sAMAccountName ms-Mcs-AdmPwd ms-Mcs-AdmPwdExpirationTime
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(&(objectClass=computer)(msLAPS-Password=*))' \
  sAMAccountName msLAPS-Password msLAPS-PasswordExpirationTime

# bloodyAD & NetExec
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(objectClass=computer)' --attr sAMAccountName,ms-Mcs-AdmPwd,ms-Mcs-AdmPwdExpirationTime
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' -M laps
```

```powershell
# LAPSToolkit (who can read LAPS)
Find-LAPSDelegatedGroups
Find-AdmPwdExtendedRights
Get-LAPSComputers
```

---

## 15. gMSA Accounts

```bash
# Find all gMSA accounts
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(objectClass=msDS-GroupManagedServiceAccount)' \
  sAMAccountName msDS-GroupMSAMembership msDS-ManagedPasswordInterval \
  msDS-ManagedPassword servicePrincipalName

bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(objectClass=msDS-GroupManagedServiceAccount)' \
  --attr sAMAccountName,msDS-GroupMSAMembership

# Retrieve gMSA password
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --gmsa
gMSADumper.py -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' -l <DC_IP>
```

---

## 16. Delegation Queries

```bash
# Unconstrained delegation (UAC 0x80000), all and excluding DCs/RODCs
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(userAccountControl:1.2.840.113556.1.4.803:=524288)' \
  sAMAccountName userAccountControl dNSHostName
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))' \
  sAMAccountName dNSHostName

# Constrained delegation & Protocol Transition (UAC 0x1000000)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(msDS-AllowedToDelegateTo=*)' \
  sAMAccountName msDS-AllowedToDelegateTo userAccountControl
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(&(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  sAMAccountName msDS-AllowedToDelegateTo

# Resource-Based Constrained Delegation (RBCD)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  sAMAccountName msDS-AllowedToActOnBehalfOfOtherIdentity
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> \
  get search --filter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  --attr sAMAccountName,msDS-AllowedToActOnBehalfOfOtherIdentity

# All delegation types at once
impacket-findDelegation '<DOMAIN>/<USERNAME>:<PASSWORD>' -dc-ip <DC_IP>
```

---

## 17. AdminSDHolder & Protected Users

```bash
# Users protected by AdminSDHolder (adminCount=1)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(&(objectClass=user)(adminCount=1))' sAMAccountName

# Members of Protected Users group
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(memberOf:1.2.840.113556.1.4.1941:=CN=Protected Users,CN=Users,DC=<DOMAIN>,DC=<TLD>)' \
  sAMAccountName

# Check AdminSDHolder template ACL
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=AdminSDHolder,CN=System,DC=<DOMAIN>,DC=<TLD>' -s base '(objectClass=*)' nTSecurityDescriptor
impacket-dacledit -action read -target-dn 'CN=AdminSDHolder,CN=System,DC=<DOMAIN>,DC=<TLD>' \
  -dc-ip <DC_IP> '<DOMAIN>/<USERNAME>:<PASSWORD>'
```

---

## 18. GPO & OU Enumeration

```bash
# All GPOs
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'CN=Policies,CN=System,DC=<DOMAIN>,DC=<TLD>' '(objectClass=groupPolicyContainer)' \
  name displayName gPCFileSysPath flags versionNumber

# GPO links (flags: 0=Enabled, 1=Disabled, 2=Enforced)
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(gPLink=*)' distinguishedName gPLink gPOptions

# All OUs
ldapsearch -H ldap://<DC_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' '(objectClass=organizationalUnit)' name distinguishedName gPLink managedBy
```

---

## 19. BloodHound Ingestor Queries

```bash
# bloodhound-python (password, DCOnly, NTLM hash, Kerberos)
bloodhound-python -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' -dc <DC_FQDN> -c All --zip
bloodhound-python -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' -dc <DC_FQDN> -c DCOnly --zip
bloodhound-python -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' -dc <DC_FQDN> -c Group,LocalAdmin,Session,Trusts,ACL,Container,GPO --zip
bloodhound-python -u '<USERNAME>' --hashes ':<NT_HASH>' -d '<DOMAIN>' -dc <DC_FQDN> -c All --zip
KRB5CCNAME=<CCACHE_FILE> bloodhound-python -u '<USERNAME>' -k --no-pass -d '<DOMAIN>' -dc <DC_FQDN> -c All --zip
```

```cmd
.\SharpHound.exe -c All --zipfilename loot.zip
.\SharpHound.exe -c DCOnly --zipfilename loot.zip
.\SharpHound.exe --CollectionMethods All --Loop --LoopDuration 02:00:00
```

---

## 20. Unauthenticated / Null Session & Signing Checks

```bash
# Test for null bind
ldapsearch -H ldap://<DC_IP> -x -b '' -s base '(objectClass=*)' namingContexts defaultNamingContext

# Enumerate via null session (if allowed)
ldapsearch -H ldap://<DC_IP> -x -b 'DC=<DOMAIN>,DC=<TLD>' '(objectClass=user)' sAMAccountName
nxc smb <DC_IP> -u '' -p '' --users --groups --pass-pol
enum4linux-ng -A <DC_IP>

# LDAP signing check (if unsigned -> NTLM relay possible)
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' -M ldap-checker
nmap --script ldap-rootdse <DC_IP>
```

---

## 21. Tool-Specific Syntax Reference

```bash
# bloodyAD
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> get object '<TARGET_USER>' [--attr attr1,attr2]
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> get search --filter '(LDAP_FILTER)' --attr attr1,attr2 [--base 'OU=Custom,DC=<DOMAIN>,DC=<TLD>']
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> set object '<TARGET_OBJECT>' <ATTRIBUTE> -v '<VALUE>'
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> add groupMember '<GROUP>' '<USER>'
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> remove groupMember '<GROUP>' '<USER>'
bloodyAD -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --host <DC_IP> set password '<USER>' '<NEW_PASSWORD>'

# windapsearch
windapsearch -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> -m Users
windapsearch -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> -m Computers
windapsearch -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> -m privileged-users
windapsearch -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> -m custom --filter '(servicePrincipalName=*)' --attributes sAMAccountName,servicePrincipalName

# ldapdomaindump
ldapdomaindump -u '<DOMAIN>\<USERNAME>' -p '<PASSWORD>' <DC_IP> -o /tmp/lddump/

# NetExec (nxc) LDAP
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --users --groups --computers
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --kerberoasting <KERBEROAST_OUTPUT> --asreproast <ASREP_OUTPUT>
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --gmsa --trusted-for-delegation --password-not-required
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' -M laps -M adcs -M maq
```

```powershell
# PowerView Quick Reference
Get-DomainUser
Get-DomainUser -Identity '<TARGET_USER>'
Get-DomainUser -SPN
Get-DomainUser -LDAPFilter '(description=*)'
Get-DomainUser -UACFilter NOT_ACCOUNTDISABLE
Get-DomainUser -AdminCount
Get-DomainComputer
Get-DomainComputer -Unconstrained
Get-DomainComputer -TrustedToAuth
Get-DomainGroup
Get-DomainGroupMember -Identity 'Domain Admins' -Recurse
Get-DomainGroup -MemberIdentity '<TARGET_USER>'
Get-DomainObjectAcl -Identity '<TARGET_USER>' -ResolveGUIDs
Find-InterestingDomainAcl -ResolveGUIDs
Get-DomainGPO
Get-DomainGPO -ComputerIdentity '<TARGET_HOST>'
Get-DomainOUGPOMapping
Get-DomainTrust
Get-ForestTrust
```

---

## 22. Filter Cheat Sheet

| Goal | LDAP Filter |
|---|---|
| All users | `(objectClass=user)` |
| All computers | `(objectClass=computer)` |
| All groups | `(objectClass=group)` |
| Enabled users | `(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))` |
| Disabled users | `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))` |
| Users with SPN | `(&(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))` |
| No pre-auth (AS-REP) | `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))` |
| Password never expires | `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))` |
| Password not required | `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))` |
| `adminCount=1` | `(&(objectClass=user)(adminCount=1))` |
| Domain Controllers | `(&(objectClass=computer)(primaryGroupID=516))` |
| RODC | `(&(objectClass=computer)(primaryGroupID=521))` |
| Unconstrained delegation | `(userAccountControl:1.2.840.113556.1.4.803:=524288)` |
| Constrained delegation | `(msDS-AllowedToDelegateTo=*)` |
| RBCD configured | `(msDS-AllowedToActOnBehalfOfOtherIdentity=*)` |
| LAPS password present | `(&(objectClass=computer)(ms-Mcs-AdmPwd=*))` |
| gMSA accounts | `(objectClass=msDS-GroupManagedServiceAccount)` |
| SID history set | `(sIDHistory=*)` |
| Users in group (recursive) | `(memberOf:1.2.840.113556.1.4.1941:=CN=<GROUP>,CN=Users,DC=<DOMAIN>,DC=<TLD>)` |
| Objects with description | `(&(objectClass=user)(description=*))` |
| GPO containers | `(objectClass=groupPolicyContainer)` |
| OUs with GPO links | `(&(objectClass=organizationalUnit)(gPLink=*))` |
| Trusts | `(objectClass=trustedDomain)` |
| Certificate templates | `(objectClass=pKICertificateTemplate)` |
| Enrollment services (CAs) | `(objectClass=pKIEnrollmentService)` |
| Schema v1 templates | `(&(objectClass=pKICertificateTemplate)(msPKI-Template-Schema-Version=1))` |
| Templates w/ SAN flag | `(&(objectClass=pKICertificateTemplate)(msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.803:=1))` |

### UAC Bitmask Reference

| Bit (Hex) | Decimal | Flag Name | Meaning |
|---|---|---|---|
| `0x2` | `2` | `ACCOUNTDISABLE` | Account disabled |
| `0x10` | `16` | `LOCKOUT` | Account locked out |
| `0x20` | `32` | `PASSWD_NOTREQD` | Password not required |
| `0x40` | `64` | `PASSWD_CANT_CHANGE` | User cannot change password |
| `0x200` | `512` | `NORMAL_ACCOUNT` | Standard user account |
| `0x800` | `2048` | `INTERDOMAIN_TRUST` | Inter-domain trust account |
| `0x1000` | `4096` | `WORKSTATION_TRUST` | Computer account |
| `0x2000` | `8192` | `SERVER_TRUST` | Domain Controller |
| `0x10000` | `65536` | `DONT_EXPIRE_PASSWORD` | Password never expires |
| `0x80000` | `524288` | `TRUSTED_FOR_DELEGATION` | Unconstrained delegation |
| `0x100000` | `1048576` | `NOT_DELEGATED` | Account cannot be delegated |
| `0x200000` | `2097152` | `USE_DES_KEY_ONLY` | Use DES only (weak) |
| `0x400000` | `4194304` | `DONT_REQUIRE_PREAUTH` | AS-REP Roastable |
| `0x1000000` | `16777216` | `TRUSTED_TO_AUTH_FOR_DELEGATION` | Protocol Transition (S4U2Self) |

### LDAP Matching Rules (OIDs)

| OID | Name | Usage |
|---|---|---|
| `1.2.840.113556.1.4.803` | `LDAP_MATCHING_RULE_BIT_AND` | Match if ALL specified bits are set |
| `1.2.840.113556.1.4.804` | `LDAP_MATCHING_RULE_BIT_OR` | Match if ANY specified bit is set |
| `1.2.840.113556.1.4.1941` | `LDAP_MATCHING_RULE_IN_CHAIN` | Recursive group membership traversal |
