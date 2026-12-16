# SSH Forwarding

Back to [Forwarding](README.md)

## Local Port Forward

Expose a remote service on a local port:

```bash
ssh -L <LOCAL_PORT>:<TARGET_HOST>:<TARGET_PORT> <USERNAME>@<PIVOT_HOST>
```

## Remote Port Forward

Expose a local service on the remote host:

```bash
ssh -R <REMOTE_PORT>:<TARGET_HOST>:<TARGET_PORT> <USERNAME>@<PIVOT_HOST>
```

## Dynamic SOCKS Proxy

```bash
ssh -D <SOCKS_PORT> <USERNAME>@<PIVOT_HOST>
```

Then point tools at the SOCKS proxy:

```bash
proxychains <COMMAND>
```

## Notes

* Use `-N` when you do not need a shell.
* Use `-f` to background the tunnel after authentication.
* Confirm the tunnel is in scope and close it when finished.
