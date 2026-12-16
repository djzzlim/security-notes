# Linux PrivEsc

Back to [Security Notes](../README.md)

Local Linux enumeration and privilege-escalation checks.

| Page | Use |
|---|---|
| [Checklist](checklist.md) | Identity, sudo, SUID, cron, services, and writable paths |

## Order

1. Identify the user, groups, and kernel.
2. Check `sudo -l` and writable configuration.
3. Enumerate SUID binaries and capabilities.
4. Review cron jobs, timers, and services.
5. Look for readable credentials, keys, and backups.
6. Validate a finding before building a full exploit chain.
