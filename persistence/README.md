# Persistence

Back to [Security Notes](../README.md)

Persistence is rarely appropriate for a lab and must be explicitly authorized on an engagement. Document every change and remove it during cleanup.

## Common Areas

| Area | What to record |
|---|---|
| Local accounts | Account name, group, creation time, removal step |
| Services | Service name, binary path, start mode, original state |
| Scheduled tasks | Task name, trigger, action, removal step |
| Credentials | Source, storage location, rotation requirement |
| Directory objects | DN, modified attribute, original value |

## Related

* [Credential Harvesting](../services/netexec.md#credential-harvesting)
* [Password Cracking](../password-cracking/README.md)
* [Lateral Movement](../lateral/README.md)

## Rule

If you cannot describe how to remove a persistence mechanism, do not create it.
