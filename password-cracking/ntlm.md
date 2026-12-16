# NTLM

Back to [Password Cracking](README.md) | Related: [Pass-the-Hash](../lateral/pass-the-hash.md)

## Hashcat

```bash
# NTLM
hashcat -m 1000 <NTLM_HASH_FILE> <WORDLIST> -r <RULE_FILE>

# NetNTLMv2
hashcat -m 5600 <NETNTLMV2_FILE> <WORDLIST> -r <RULE_FILE>
```

## John

```bash
john --format=NT --wordlist=<WORDLIST> <NTLM_HASH_FILE>
john --format=netntlmv2 --wordlist=<WORDLIST> <NETNTLMV2_FILE>
```

## Notes

* NTLM is fast to test; use rules and targeted wordlists.
* A recovered NTLM hash can sometimes be used directly with [Pass-the-Hash](../lateral/pass-the-hash.md).
* Do not store recovered credentials in the repository.
