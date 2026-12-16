# FTP

Back to [Services](README.md) | Related: [SMB](smb.md) | [SSH](ssh.md)

FTP normally listens on TCP 21, with data connections negotiated separately. Check anonymous access first, then test any credentials found elsewhere in the engagement.

## NetExec

Directory listing:

```bash
nxc ftp <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --ls
nxc ftp <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' --ls '<REMOTE_DIR>'
```

Anonymous access:

```bash
nxc ftp <TARGET_IP> -u 'anonymous' -p '' --ls
```

File retrieval:

```bash
nxc ftp <TARGET_IP> -u '<USERNAME>' -p '<PASSWORD>' \
  --ls '<REMOTE_DIR>' --get '<FILENAME>'
```

## Notes

* FTP sends credentials in plaintext. Capture traffic only within the authorized scope.
* Download files only when needed to prove impact; keep recovered data out of the repository.
* Record the remote path, local output path, and what the file contains.
