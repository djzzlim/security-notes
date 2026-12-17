# BloodHound & SharpHound

BloodHound handles **relationship collection and attack-path analysis** using graph theory to identify paths to high-value targets. For protocol enumeration, see [NetExec (`nxc`)](netexec.md); for executing LDAP/SAMR object modifications, see [BloodyAD](bloodyad.md); for Cypher analysis queries, see [BloodHound Cypher Queries](bloodhound-cypher.md).

---

## 1. Collection Overview & Tool Comparison

BloodHound ingestors collect Users, Computers, Groups, Domain Properties/Trusts, ACLs, Kerberos/Delegation metadata, ADCS templates/CAs, and active Sessions into JSON/ZIP archives for import into BloodHound CE.

| Tool | Speed | Stealth | Coverage | Environment | Best For |
|---|---|---|---|---|---|
| **`bloodhound-python`** | Fast | Medium | Complete | Linux (Python) | Remote initial recon & full collection |
| **`RustHound`** | Very Fast | High | Complete | Linux (single binary) | High-speed or minimal-dependency remote collection |
| **`SharpHound.exe`** | Fast | Low | Complete | Windows (.NET) | Authoritative Windows/session/local-admin collection |
| **`SOAPHound.exe`** | Fast | Medium | High | Windows (ADWS) | Environments restricting raw LDAP queries |
| **NetExec (`nxc`)** | Fast | Medium | Good | Linux (Python) | Quick `--bloodhound` collection during protocol enum |
| **Windows Native (AD/ADSI)** | Slow–Medium | Medium–High | Partial | Windows built-in | Living-off-the-land fallback |

---

## 2. Remote Collection (Linux)

### `bloodhound-python`

```bash
# Install
pip install bloodhound
```

```bash
# Basic collection (specify DC IP as nameserver -ns, or DC FQDN with -dc)
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -c All -ns <DC_IP> -o <OUTPUT_DIR>
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -c All --zip -ns <DC_IP>

# Specific collection types (comma-separated, no spaces)
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -dc <DC_FQDN> -ns <DC_IP> \
  -c User,Computer,Group,ACL,Trusts,ADCS,GPOAclEditor,Session,LoggedIn,Container

# DC-only (skips SMB session/local-admin checks — lower noise)
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -dc <DC_FQDN> -ns <DC_IP> -c DCOnly --zip

# Cross-domain / Global Catalog, LDAPS & explicit LDAP server
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -dc <DC_FQDN> -ns <DC_IP> --use-gc -c All
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -dc <DC_FQDN> -ns <DC_IP> --protocol ldaps -c All
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -dc <DC_FQDN> --ldapserver <LDAP_HOST> -c All

# Stealth / DNS, throttling, no-preauth & null-session fallback
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -ns <DC_IP> --throttle 500 --no-dns -c All
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' --use-dns -c All
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -ns <DC_IP> --no-preauth -c All
bloodhound-python -d '<DOMAIN>' -u '' -p '' -dc <DC_FQDN> -ns <DC_IP> --allow-cleartext

# Multi-domain loop via DNS SRV lookup
for domain in <DOMAIN_1> <DOMAIN_2>; do
  bloodhound-python -u "<USERNAME>@$domain" -p '<PASSWORD>' -d "$domain" -dc "$(dig +short $domain SRV | head -1 | awk '{print $NF}')" -c All --zip
done
```

### `RustHound`

```bash
# Password authentication
rusthound -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> -o <OUTPUT_DIR> --zip

# NTLM hash & Kerberos authentication
rusthound -d '<DOMAIN>' -u '<USERNAME>' --hash '<NT_HASH>' --dc <DC_IP> -o <OUTPUT_DIR> --zip
rusthound -d '<DOMAIN>' -u '<USERNAME>' -k --ccache <CCACHE_FILE> --dc <DC_IP> -o <OUTPUT_DIR> --zip

# Specific collections, threading, loop & stealth
rusthound -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> \
  -o <OUTPUT_DIR> -c users,groups,computers,acls,trusts,adcs -t 10 --stealth --zip
rusthound -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' --dc <DC_IP> -o <OUTPUT_DIR> --loop --loopdelay 3600
```

### NetExec (`nxc`) & Hybrid Chains

```bash
# Quick BloodHound & supplemental SMB/LDAP modules
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --bloodhound --dns-server <DNS_IP> --dns-tcp -c All
nxc smb <INTERNAL_CIDR> -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' -M enum_sessions
nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' -d '<DOMAIN>' -M spooler -M shadowcreds -M enum_delegation
```

> For targeted LDAP/SAMR object queries with BloodyAD or raw `ldapsearch` filters, see [BloodyAD](bloodyad.md) and [AD LDAP Search Queries](ldap-queries.md).

---

## 3. Windows Collection (`SharpHound.exe` / `SOAPHound.exe`)

```cmd
.\SharpHound.exe -c All
.\SharpHound.exe -c All,GPOLocalGroup --zipfilename output.zip
.\SharpHound.exe -c DCOnly
.\SharpHound.exe -c User,Computer,Group,ACL,Trusts,ADCS,LocalAdmin -d <DOMAIN> --outputdirectory C:\temp\bh\
.\SharpHound.exe --CollectionMethods Session --Loop --Loopduration 05:00:00
.\SharpHound.exe -c Session --sessionmethod api
.\SharpHound.exe -c All --throttle 100 --maxthreads 20
.\SharpHound.exe -c User,Computer,Group,ACL,Trusts --nolocaladmin

runas /netonly /user:<DOMAIN>\<USERNAME> cmd.exe
SharpHound.exe -d <DOMAIN>

SOAPHound.exe --showstats -c c:\temp\cache.txt
SOAPHound.exe -c c:\temp\cache.txt --bhdump -o c:\temp\bloodhound-output
```

---

## 4. Windows Native Fallback Enumeration

When external ingestors cannot be dropped or run, native Windows tools can gather core domain inventory:

```powershell
# Active Directory PowerShell Module (requires RSAT or DC)
Import-Module ActiveDirectory
Get-ADUser -Filter * -Properties ServicePrincipalName,Enabled | Select-Object Name,SamAccountName,SID,Enabled,ServicePrincipalName
Get-ADComputer -Filter * -Properties OperatingSystem,Enabled | Select-Object Name,OperatingSystem,Enabled
Get-ADGroup -Filter * -Properties Members | Select-Object Name,GroupScope,Members
Get-ADDomain | Select-Object *
Get-ADForest | Select-Object *
Get-ADTrust -Filter * | Select-Object Name,Direction,TrustType

# ADSI / .NET DirectorySearcher & ACL read (no RSAT module required)
[System.DirectoryServices.DirectoryEntry]::new('LDAP://RootDSE').Properties
$root = [System.DirectoryServices.DirectoryEntry]::new('LDAP://DC=<DOMAIN>,DC=<TLD>')
$searcher = [System.DirectoryServices.DirectorySearcher]::new($root)
$searcher.Filter = '(&(objectClass=user)(objectCategory=person))'
$searcher.FindAll() | ForEach-Object { $_.Properties['samaccountname'] }
([System.DirectoryServices.DirectoryEntry]::new('LDAP://CN=Domain Admins,CN=Users,DC=<DOMAIN>,DC=<TLD>')).ObjectSecurity.Access

# WMI, Registry session clues & PowerShell sessions
Get-WmiObject Win32_ComputerSystem
Get-WmiObject Win32_GroupUser | Where-Object { $_.GroupComponent.Name -eq 'Administrators' }
Get-PSSession | Select-Object ComputerName, Id, State
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4688} -MaxEvents 1000 | Select-Object TimeCreated
```

```cmd
dsquery user -limit 0
dsquery computer -limit 0
dsquery group -name "Domain Admins" | dsget group -members -expand
dsquery * domainroot -filter "(&(objectClass=user)(objectCategory=person))" -limit 0
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI" /s
reg query "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares" /s
net session
net view \\<TARGET_HOST> /all
```

---

## 5. Authentication Variations

```bash
# 1. Password (bloodhound-python)
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' -ns <DC_IP> -c All

# 2. NTLM Hash (Pass-the-Hash)
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' --hashes ':<NT_HASH>' -ns <DC_IP> -c All

# 3. Kerberos Ticket (Pass-the-Ticket)
export KRB5CCNAME=<CCACHE_FILE>
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -k --no-pass -dc <DC_FQDN> -ns <DC_IP> -c All

# 4. AES256 Key (Pass-the-Key -> get TGT first)
impacket-getTGT -aesKey '<AES256_KEY>' '<DOMAIN>/<USERNAME>'
export KRB5CCNAME='<USERNAME>.ccache'
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' -k --no-pass -dc <DC_FQDN> -ns <DC_IP> -c All

# 5. Offline SAM/SYSTEM hive -> NTLM hash -> Pass-the-Hash
impacket-secretsdump -sam SAM -system SYSTEM LOCAL
bloodhound-python -d '<DOMAIN>' -u '<USERNAME>' --hashes ':<NT_HASH>' -ns <DC_IP> -c All

# 6. Through a pivot tunnel (SSH / Ligolo-ng)
# SSH port forward: ssh <USERNAME>@<PIVOT_HOST> -L 389:<DC_IP>:389
# With Ligolo-ng active, target <DC_IP> directly via the tunnel interface
```

---

## 6. Collection Flags & Output Reference

| Flag | Collects | Notes |
|---|---|---|
| `All` | All default collection methods | Most complete; includes SMB session/local-admin probes |
| `DCOnly` | Users, Computers, Groups, ACLs, Trusts, GPOs | LDAP-only; avoids noisy SMB touches to workstations |
| `User` / `Computer` / `Group` | Core AD objects & group nesting | Required baseline |
| `ACL` | Object DACLs | Essential for `GenericAll`, `WriteDACL`, `DCSync`, RBCD |
| `Trusts` | Domain & forest trusts | Maps cross-domain paths |
| `ADCS` | Certificate templates & CAs | Detects ESC misconfigurations |
| `GPOAclEditor` / `Container` | GPO permissions & OU structure | Maps policy delegation paths |
| `LocalAdmin` | Local admin group members (SMB) | Requires network reachability to endpoints |
| `Session` / `LoggedIn` | Active user sessions (NetSess / Registry) | Maps credential exposure on hosts |

```text
<OUTPUT_DIR>/
├── computers_*.json
├── domains_*.json
├── users_*.json
├── groups_*.json
├── ous_*.json
├── gpos_*.json
├── trusts_*.json
├── containers_*.json
├── sessions_*.json
└── <TIMESTAMP>_bloodhound.zip   # Upload directly in BloodHound CE GUI
```

```bash
# GUI upload / import paths (legacy BloodHound: ~/.config/bloodhound/ | %APPDATA%\BloodHound\)
# Merge multiple JSON files if needed, then validate JSON syntax
python3 -c "import json, glob; d={}; [d.update(json.load(open(f))) for f in glob.glob('<OUTPUT_DIR>/*.json')]; json.dump(d, open('merged_output.json','w'), indent=2)"
python3 -m json.tool <OUTPUT_DIR>/users_*.json > /dev/null
```

---

## 7. Key Relationships

| Edge | Meaning |
|---|---|
| `GenericAll` | Full control over object |
| `GenericWrite` | Write any non-protected property |
| `WriteDACL` | Modify ACL (grant yourself rights) |
| `WriteOwner` | Change object owner |
| `ForceChangePassword` | Reset password without knowing current |
| `AddMember` | Add users to group |
| `AllExtendedRights` | Includes replication rights (`GetChanges` / `GetChangesAll`) |
| `AddKeyCredentialLink` | Shadow Credentials (`msDS-KeyCredentialLink`) |
| `AllowedToDelegate` | Constrained Delegation target |
| `AdminTo` / `HasSession` / `CanRDP` | Local admin, active session, and RDP access |

---

## 8. Detection & Troubleshooting

### Detection & Evasion Considerations

- High-volume LDAP queries (`bloodhound-python`, `SharpHound`) and SMB `NetSessionEnum` sweeps across workstations trigger SIEM/MDI alerts (`4624`/`4625` sweeps, `4688` process creation).
- Reduce footprint by using `-c DCOnly` or `-c User,Computer,Group,ACL`, adding `--throttle <MS>`, and authenticating via Kerberos (`-k`) where possible.

### Common Issues

| Issue | Fix |
|---|---|
| Cannot bind to LDAP / Domain not found | Verify SRV/DNS (`nslookup -type=SRV _ldap._tcp.dc._msdcs.<DOMAIN>`), pass `-ns <DC_IP>` and `-dc <DC_FQDN>` explicitly |
| Access denied / Insufficient privileges | Use higher-priv credentials or verify replication ACLs (`bloodyAD get acl "DC=<DOMAIN>,DC=<TLD>"`) |
| Missing ACL data | Check replication/ACL rights (`bloodyAD get acl "DC=<DOMAIN>,DC=<TLD>"`) or run with elevated privileges via [BloodyAD](bloodyad.md) |
| Slow enumeration | Increase threads (`rusthound -t 20`, `SharpHound --maxthreads 50`) or run `bloodhound-python` in parallel per `-c User`, `Computer`, `Group`, `ACL` |
| Cross-domain collection fails | Add `--use-gc` or run collection per trusted domain separately |
| Session data empty | Session enumeration requires network access to endpoints and often local admin privileges (`Session` vs `LocalAdmin`) |
| `SharpHound.exe` blocked on Windows | Check `dotnet --version`, remove Mark-of-the-Web (`Unblock-File -Path .\SharpHound.exe`), or run in-memory (`execute-assembly SharpHound.exe` / `Invoke-SharpHound.ps1`) |
| GUI won't import JSON | Validate JSON (`python3 -m json.tool users.json > /dev/null`) and prefer `--zip` archives |

---

## 9. Cypher Analysis Queries

For the complete BloodHound CE Cypher query reference (enumeration, ACL abuse, delegation, ADCS, lateral movement, privilege escalation, persistence, and detection), see [BloodHound Cypher Queries](bloodhound-cypher.md).

```cypher
// AS-REP Roastable (BloodHound CE uses dontreqpreauth; legacy BH uses dontrepreauth)
MATCH (u:User {dontreqpreauth: true, enabled: true}) RETURN u

// Kerberoastable
MATCH (u:User {hasspn: true, enabled: true}) RETURN u

// Shortest path to Domain Admins
MATCH p=shortestPath((u:User {name: '<USERNAME>@<DOMAIN>'})-[*1..15]->(g:Group {name: 'DOMAIN ADMINS@<DOMAIN>'})) RETURN p

// Unconstrained Delegation computers
MATCH (c:Computer {unconstraineddelegation: true, enabled: true}) RETURN c

// LAPS enabled
MATCH (c:Computer {haslaps: true}) RETURN c
```
