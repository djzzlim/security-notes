# Kerberos

Back to [Password Cracking](README.md) | Related: [Kerberoasting](../initial-attacks/kerberoasting.md) | [AS-REP Roasting](../initial-attacks/asreproasting.md)

## Hashcat

```bash
# Kerberoast, etype 23
hashcat -m 13100 <KERBEROAST_OUTPUT> <WORDLIST> -r <RULE_FILE>

# AS-REP, etype 23
hashcat -m 18200 <ASREP_OUTPUT> <WORDLIST> -r <RULE_FILE>

# Kerberoast, AES
hashcat -m 19600 <KERBEROAST_OUTPUT> <WORDLIST>
hashcat -m 19700 <KERBEROAST_OUTPUT> <WORDLIST>

# AS-REP, AES
hashcat -m 19800 <ASREP_OUTPUT> <WORDLIST>
hashcat -m 19900 <ASREP_OUTPUT> <WORDLIST>
```

## John

```bash
john --format=krb5tgs --wordlist=<WORDLIST> <KERBEROAST_OUTPUT>
john --format=krb5asrep --wordlist=<WORDLIST> <ASREP_OUTPUT>
```

## Check the Mode

The etype is visible in the captured hash or in the ticket output. Use the matching mode rather than guessing.
