# SMB, LDAP, and NFS

Back to [Cheatsheets](README.md)

## SMB

```bash
nxc smb <TARGET_IP>
nxc smb <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --shares
smbclient -L //<TARGET_IP>/ -U '<USERNAME>'
smbclient //<TARGET_IP>/<SHARE> -U '<USERNAME>'
```

Inside `smbclient`:

```text
recurse on
ls
mget *
```

## LDAP

Active Directory-style bind:

```bash
ldapsearch -x -H ldap://<TARGET_IP> -D '<USERNAME>@<DOMAIN>' -w '<PASSWORD>' -b 'DC=<DOMAIN>,DC=<TLD>'
```

OpenLDAP-style bind:

```bash
ldapsearch -x -H ldap://<TARGET_IP> \
  -D 'uid=<USERNAME>,ou=people,dc=<DOMAIN>,dc=<TLD>' \
  -w '<PASSWORD>' -b 'dc=<DOMAIN>,dc=<TLD>'
```

If the bind fails, verify the expected DN format rather than assuming the credential is invalid.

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
