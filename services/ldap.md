# LDAP

Back to [Services](README.md) | Related: [SMB](smb.md) | [NetExec](../ad/netexec.md)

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
