# SMB, LDAP, and NFS

Back to [Cheatsheets](README.md)

## SMB Enumeration

Reference: [SMB Enumeration Cheatsheet - 0xdf](https://0xdf.gitlab.io/cheatsheets/smb-enum)

SMB normally listens on TCP 445. The primary goal is usually the file system: find readable data, writable locations, and clues for the next step. User enumeration and missing patches are secondary checks.

### Checklist

When TCP 445 is open:

1. Enumerate the host and note the hostname, domain, OS build, SMB signing state, and SMBv1 state.
2. List shares with valid credentials, guest, and null authentication.
3. Browse each readable share and look for files, scripts, backups, and configuration data.
4. Spider shares at scale and search file names and contents.
5. Enumerate users and groups through RID cycling or SAMR.
6. Check for SMB vulnerabilities on older or unpatched systems.

### Tools

| Tool | Use |
|---|---|
| `nxc` / `netexec` | Host, share, user, and module-based enumeration |
| `smbclient` | Interactive share browsing and file transfer |
| `manspider` | Search large shares by filename, extension, and content |
| Impacket | `smbclient.py`, `lookupsid.py`, and `samrdump.py` |
| `nmap` | Service detection and SMB vulnerability scripts |
| `smbmap`, `enum4linux-ng` | Alternative share and host enumeration |

Tool setup:

```bash
pipx install git+https://github.com/Pennyw0rth/NetExec
sudo apt install smbclient nmap
pipx install impacket
docker run --rm -it blacklanternsecurity/manspider
```

### Host and Share Enumeration

```bash
nxc smb <TARGET_IP>
nxc smb <TARGET_IP> --shares
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --shares
nxc smb <TARGET_IP> -u 'guest' -p '' --shares
nxc smb <TARGET_IP> -u 'guest' -p '<INVALID_PASSWORD>' --shares
nxc smb <TARGET_IP> --shares -u '<INVALID_USER>' -p '<INVALID_PASSWORD>'
smbclient -N -L //<TARGET_IP>
smbclient -L //<TARGET_IP> -U '<USERNAME>'
echo exit | smbclient -L //<TARGET_IP>
```

Alternative share enumeration:

```bash
smbmap -H <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
enum4linux-ng -A <TARGET_IP>
```

The basic `nxc smb` banner usually shows the hostname, domain, Windows build, whether signing is required, and whether SMBv1 is enabled.

Try more than one authentication path before concluding that SMB is inaccessible:

* No credentials
* Guest or a bad username with a blank password
* Valid domain or local credentials
* Kerberos where NTLM authentication is disabled

### Browse Shares

```bash
smbclient //<TARGET_IP>/<SHARE> -N
smbclient //<TARGET_IP>/<SHARE> -U '<USERNAME>' '<PASSWORD>'
```

Inside `smbclient`:

```text
cd <DIR>
ls
get <FILE>
recurse on
mget *
```

### Spider Shares

```bash
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M spider_plus
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M spider_plus \
  -o DOWNLOAD_FLAG=True

manspider.py --threads 256 <TARGET_CIDR> -u '<USERNAME>' -p '<PASSWORD>'
```

`spider_plus` records share-file metadata, including paths, timestamps, and sizes. `manspider` searches large shares for filenames and content, including PDFs and Office documents.

Inspect the collected metadata:

```bash
cat /tmp/nxc_spider_plus/<TARGET_IP>.json
```

### Kerberos Authentication

```bash
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -k
smbclient.py '<DOMAIN>/<USERNAME>:<PASSWORD>@<TARGET_HOST>' -k -no-pass
```

Inside the Impacket client, use `shares`, `use <SHARE>`, and `ls`.

### User and Object Enumeration

RID cycling:

```bash
lookupsid.py 'guest@<TARGET_IP>' -no-pass
nxc smb <TARGET_IP> -u 'guest' -p '' --rid-brute
```

SAM remote interface:

```bash
samrdump.py '<DOMAIN>/<USERNAME>:<PASSWORD>@<TARGET_IP>'
```

Manual RPC lookup:

```bash
rpcclient <TARGET_IP> -U 'guest%'
```

At the `rpcclient` prompt:

```text
lookupnames <USERNAME>
lookupsids <SID>
```


### Vulnerability Checks

```bash
nmap --script smb-vuln* -p 139,445 <TARGET_IP>
```

SMB vulnerabilities are less common than misconfigurations, but older systems are worth checking for MS06-025, MS08-067, and MS17-010.

### Samba

`smbclient` also works against Samba shares on Linux hosts. Use service detection to identify the Samba version and check for known issues:

```bash
nmap -sCV -p 139,445 <TARGET_IP>
```

If the version is not clear from the scan, capture a null-session negotiation with `tcpdump` while running `smbclient -L <TARGET_IP>`, then inspect the SMB packet capture.

## LDAP Enumeration

Reference: [LDAP Enumeration with ldapsearch - Shinning Star](https://myshinningstar.com/2024/10/23/ldap-enumeration-with-ldapsearch/)

Install the OpenLDAP client utilities:

```bash
sudo apt install ldap-utils
```

Active Directory-style simple bind:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>'
```

OpenLDAP-style bind:

```bash
ldapsearch -x -H ldap://<TARGET_IP> \
  -D 'uid=<USERNAME>,ou=people,dc=<DOMAIN>,dc=<TLD>' \
  -w '<PASSWORD>' -b 'dc=<DOMAIN>,dc=<TLD>'
```

If the bind fails, verify the expected DN or UPN format rather than assuming the credential is invalid. Add `-x` when the client defaults to SASL and you need a simple bind.

### Retrieve a Specific User

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(sAMAccountName=<TARGET_USER>)' '*'
```

`'*'` returns all attributes. Request specific attributes when the full record is too noisy.

### Search the Description Field

Users with a non-empty description:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(&(objectClass=user)(description=*))' 'description'
```

Exclude default built-in descriptions and show only matching values:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(&(objectClass=user)(description=*)(!(description=Built-in account*)))' \
  'description' | grep '^description'
```

If computer objects appear in the results, add `(!(objectClass=computer))` to the filter or use `(objectCategory=person)`.

### LAPS Passwords

Requires permission to read the LAPS attribute:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(ms-mcs-admpwd=*)' ms-mcs-admpwd
```

`ms-mcs-admpwd` is the legacy LAPS attribute. Newer Windows LAPS deployments may expose different attributes.

### Kerberoastable Accounts

Users with a service principal name:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(servicePrincipalName=*)' sAMAccountName servicePrincipalName
```

### Filter Notes

* Quote filters so the shell does not expand `*`.
* `attribute=*` means the attribute exists and is non-empty.
* `!` negates a condition inside an `(&(...))` filter.
* Start broad, then request only the attributes needed for the finding.

## NFS

```bash
showmount -e <TARGET_IP>
nxc nfs <TARGET_IP> --enum-shares
```

Mount an authorized export:

```bash
sudo mount -t nfs <TARGET_IP>:/<EXPORT> /mnt/<MOUNT>
```

Review:

* Export path and allowed clients
* `root_squash` versus `no_root_squash`
* File ownership and permissions
* Writable directories and configuration files

## Reminder

Protocol enumeration is only the start. Explain what the share, directory entry, or export allows an authenticated user to do.
