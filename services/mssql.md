# MSSQL

Back to [Services](README.md) | Related: [SMB](smb.md) | [WinRM](winrm.md)

MSSQL commonly listens on TCP 1433. Confirm the authentication mode, database access, and whether `xp_cmdshell` is available before attempting execution.

## NetExec Authentication and Information

```bash
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>'
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -d '<DATABASE>'
```

Pass-the-Hash:

```bash
nxc mssql <TARGET_IP> -u '<USERNAME>' -H '<NT_HASH>'
```

## Command Execution

Command execution uses `xp_cmdshell`:

```bash
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' -x 'whoami'
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  -x 'powershell -c Get-Host'
```

## File Operations

Download a file:

```bash
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --get-file '<REMOTE_FILE>' '<LOCAL_OUTPUT>'
```

Upload a file:

```bash
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --put-file '<LOCAL_FILE>' '<REMOTE_PATH>'
```

## Database Queries

```bash
nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  -q 'SELECT @@VERSION'

nxc mssql <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --query 'SELECT name FROM sys.databases'
```

## Notes

* Use `-d '<DATABASE>'` when a query or action must run in a specific database.
* `xp_cmdshell` execution runs in the SQL service context unless a higher-privilege path is found.
* Record the database, query, and returned output together.
* Do not publish connection strings, credentials, or real database contents.
