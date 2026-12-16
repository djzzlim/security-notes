# LDAP


Reference: [LDAP Enumeration with ldapsearch - Shinning Star](https://myshinningstar.com/2024/10/23/ldap-enumeration-with-ldapsearch/)

Install the OpenLDAP client utilities:

```bash
sudo apt install ldap-utils
```

## Binds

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

## Retrieve a Specific User

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(sAMAccountName=<TARGET_USER>)' '*'
```

`'*'` returns all attributes. Request specific attributes when the full record is too noisy.

## Search the Description Field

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

## LAPS Passwords

Requires permission to read the LAPS attribute:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(ms-mcs-admpwd=*)' ms-mcs-admpwd
```

`ms-mcs-admpwd` is the legacy LAPS attribute. Newer Windows LAPS deployments may expose different attributes.

## Kerberoastable Accounts

Users with a service principal name:

```bash
ldapsearch -x -H ldap://<DC_IP> \
  -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' \
  -b 'DC=<DOMAIN>,DC=<TLD>' \
  '(servicePrincipalName=*)' sAMAccountName servicePrincipalName
```

## Filter Notes

* Quote filters so the shell does not expand `*`.
* `attribute=*` means the attribute exists and is non-empty.
* `!` negates a condition inside an `(&(...))` filter.
* Start broad, then request only the attributes needed for the finding.

## NetExec LDAP

### Authentication

Null session:

```bash
nxc ldap <TARGET_IP> -u '' -p ''
```

Password authentication:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
```

Kerberos:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -k
nxc ldap <TARGET_IP> --use-kcache
```

Credential files:

```bash
nxc ldap <TARGET_IP> -u <USERS_FILE> -p <PASSWORDS_FILE>
```

### User and Group Enumeration

```bash
# Unauthenticated
nxc ldap <TARGET_IP> -u '' -p '' --users
nxc ldap <TARGET_IP> -u '' -p '' --groups

# Authenticated
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --users
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --groups

# Advanced
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --users --groups --admin-count \
  --trusted-for-delegation --password-not-required
```

### Kerberos Attacks

Kerberoasting:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --kerberoasting <KERBEROAST_OUTPUT>
```

AS-REP roasting:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --asreproast <ASREP_OUTPUT>

nxc ldap <TARGET_IP> -u <USERS_FILE> -p '' \
  --asreproast <ASREP_OUTPUT>
```

See [Kerberoasting](../initial-attacks/kerberoasting.md), including [targetedKerberoast](../initial-attacks/kerberoasting.md#targeted-kerberoasting) for users without an existing SPN, and [AS-REP Roasting](../initial-attacks/asreproasting.md).

### BloodHound Collection

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --bloodhound \
  --dns-server <DNS_IP> --dns-tcp -c All

nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --bloodhound \
  --dns-server <DNS_IP> -c DCOnly
```

### LDAP Security Checks

LDAP signing and binding:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M ldap-checker
```

Channel binding:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M ldap-checker \
  -o ACTION=CHANNELBIND
```

### Delegation Enumeration

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --find-delegation
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --trusted-for-delegation
```

### Active Directory Certificate Services

Enumerate ADCS:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M adcs
```

Check certificate templates:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M adcs \
  -o SERVER=<CA_SERVER>
```

### Machine Account Operations

MachineAccountQuota:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M maq
```

Pre-Windows 2000 computer accounts:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M pre2k
```

### LAPS and gMSA

Read LAPS passwords with an account that has the required AD permissions:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -M laps
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --laps
```

gMSA enumeration:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --gmsa
```

Convert a gMSA ID:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --gmsa-convert-id '<GMSA_ID>'
```

Decrypt a gMSA password:

```bash
nxc ldap <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --gmsa-decrypt-lsa '<GMSA_ACCOUNT>'
```

LAPS can also be read over SMB on the [SMB](smb.md#credential-harvesting) page.

## Operational Notes

* Confirm the source account, target object, and permission before changing directory state.
* Prefer read-only enumeration before ACL or credential operations.
* Record the command, output, and interpretation together.
* Clean up directory changes and uploaded files when authorized.
* Do not publish credentials, hashes, or real domain data in these notes.
