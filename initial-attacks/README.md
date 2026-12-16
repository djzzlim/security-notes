# Initial Attacks

Back to [Security Notes](../README.md)

Credential-access techniques used after discovery and before privilege escalation.

| Page | Use |
|---|---|
| [AS-REP Roasting](asreproasting.md) | Request crackable AS-REP responses for accounts without pre-authentication |
| [Kerberoasting](kerberoasting.md) | Request service tickets for accounts with SPNs |
| [Password Spraying](password-spraying.md) | Test a small set of likely passwords while respecting lockout policy |

## Rules

* Confirm authorization before requesting tickets or testing credentials.
* Check account lockout policy before spraying.
* Store hashes and tickets outside the repository.
* Record the command, target, and result without publishing secrets.
