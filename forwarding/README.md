# Forwarding

Back to [Security Notes](../README.md)

Pivot and tunnel traffic only within the authorized scope.

| Page | Use |
|---|---|
| [SSH](ssh.md) | Local, remote, and dynamic port forwarding |
| [Chisel](chisel.md) | TCP tunneling over HTTP |
| [Ligolo-ng](ligolo-ng.md) | TUN-based pivoting |

## Notes

* Record every listener, tunnel, and route you create.
* Remove tunnels and routes during cleanup.
* Verify the traffic path before running tools through it.
