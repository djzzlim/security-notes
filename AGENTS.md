# AGENTS.md — Security Notes

Guidance for AI assistants reading, editing, or adding notes in this repository.

## What This Repository Is

This is a **public GitBook working notebook** for offensive security, penetration testing, OSCP/lab exam prep, and defensive takeaways.

- **Publishing setup:** [.gitbook.yaml](.gitbook.yaml) uses [README.md](README.md) as the landing page and [SUMMARY.md](SUMMARY.md) as the sidebar navigation.
- **GitBook sync:** Pushing to `main` on `origin` updates the published GitBook site. Only commit and push when explicitly asked, and never push after importing/refactoring notes until the completeness check and `scripts/validate-notes.ps1` pass and the user approves.
- **Keep repo meta-files out of GitBook:** Do **not** add `AGENTS.md`, `scripts/`, or hook files to `SUMMARY.md`.

---

## Repository Structure

| Folder / File | Purpose |
|---|---|
| `start-here/` | Notebook rules ([how-to-use-these-notes.md](start-here/how-to-use-these-notes.md)) and [note-template.md](start-here/note-template.md) |
| `methodology/` | Pentest phases and [engagement-workflow.md](methodology/engagement-workflow.md) |
| `scanning/` | Reconnaissance and Nmap scans |
| `services/` | Port/protocol-specific enumeration & exploitation (`smb.md`, `ldap.md`, `mssql.md`, `http.md`, etc.) |
| `ad/` | Active Directory attack methodology, Kerberos, `nxc`, `bloodyAD`, BloodHound, roasting, RBCD, and AD/Linux-in-AD misconfigs |
| `lateral/` | Pass-the-Hash and remote management (`winrm`, `smb`, `rdp`, `ssh`) |
| `persistence/` | Persistence tracking & cleanup rules |
| `windows-privesc/` | Windows PrivEsc checklist, local privesc, credential dumping, Potato attacks, group abuses, UAC |
| `linux-privesc/` | Linux PrivEsc checklist & enumeration order |
| `password-cracking/` | Hashcat & John workflows for Kerberos (`13100`/`18200`/`19600`–`19900`) and NTLM (`1000`/`5600`) |
| `forwarding/` | Pivoting & Tunnelling (`ssh.md`, `chisel.md`, `ligolo-ng.md`) — titled **Pivoting & Tunnelling** in `SUMMARY.md` |
| `lab-notes/` | Sanitized lab writeups and [lab-note-template.md](lab-notes/lab-note-template.md) |
| `initial-attacks/`, `privs-and-groups/` | Legacy placeholder `README.md` directories left after AD/Windows restructuring; do not add new broken links pointing into them |

---

## Non-Negotiable Public-Content Rules

Everything here is published openly. Before writing or editing any note:

1. **Never include sensitive or target-identifying data:**
   - No lab flags, challenge answers, real passwords, NTLM/Kerberos hashes, API keys, or tokens.
   - No client names, internal hostnames, real private IPs, or active assessment output.
   - Keep raw scans, captured hashes/tickets, and recovered credentials outside Git.
2. **Always use `<UPPER_SNAKE_CASE>` placeholders** in new or edited commands:
   - Hosts & network: `<TARGET_IP>`, `<TARGET_HOST>`, `<DC_IP>`, `<DC_FQDN>`, `<ATTACKER_IP>`, `<DNS_IP>`, `<CA_HOST>`, `<PIVOT_HOST>`, `<INTERNAL_CIDR>`
   - Identity & secrets: `<DOMAIN>`, `<TLD>`, `<USERNAME>`, `<PASSWORD>`, `<NT_HASH>`, `<LM_HASH>`, `<TARGET_USER>`, `<TARGET_COMPUTER>`, `<REDACTED>`
   - Files & outputs: `<USERS_FILE>`, `<PASSWORDS_FILE>`, `<HASHES_FILE>`, `<WORDLIST>`, `<RULE_FILE>`, `<ASREP_OUTPUT>`, `<KERBEROAST_OUTPUT>`
   - *(Some older notes still contain sample values like `192.168.1.10`, `john`, `Password123`, or `corp.local`; do not copy that pattern into new notes.)*
3. **Authorized scope & cleanup mindset:** Notes assume authorized testing/labs, read-only enumeration before noisy or state-changing actions (e.g., check `--pass-pol` before spraying), and cleanup of created accounts, binaries, SPNs, RBCD entries, and tunnels.

---

## Writing Style & Formatting Rules

Match the note type you are editing:

### 1. Exam / Cheatsheet Notes (`services/`, `ad/`, `windows-privesc/`, `linux-privesc/`, `lateral/`, `forwarding/`, `password-cracking/`, `scanning/`)

- **Optimized for fast scanning and copy-paste during labs/exams.**
- Open with a concise `# Title` and 1–3 sentences stating what the service/technique is, default ports, or prerequisites.
- Use clear `##` sections, `###` subsections, and `---` horizontal dividers on longer pages.
- **Leave a blank line** after every heading and before/after code blocks and tables. Do not pack headings, prose, and code fences into dense unspaced walls of text.
- Use **Markdown tables** for quick lookups (tool selection, flags, hash modes, protocol commands, BloodHound edges).
- Use **fenced code blocks** with explicit languages: `bash` (Linux attacker tools), `cmd` / `powershell` (Windows target commands), `sql`, `cypher`, `http`, `groovy`, `c`, `markdown`, or `text`.
  - In `cmd` blocks, avoid `#` comment lines (they fail if pasted into `cmd.exe`); keep `cmd` commands clean and directly pasteable.
  - Quote placeholders that may contain spaces or special characters (e.g., `'<USERNAME>'`, `'<PASSWORD>'`, `'<DOMAIN>'`).
  - Prefer `nxc` (`NetExec`) over deprecated `crackmapexec`, and follow the `impacket-*` / `bloodyAD` / `Rubeus.exe` / `certipy` conventions used in the repo.
- **Do not over-condense** notes by stripping spacing, removing helpful tables, or jamming flag explanations into single-line prose. Keep commands scannable and easy to copy.

### 2. Process & Lab Notes (`methodology/`, `lab-notes/`, `start-here/`)

- Follow [start-here/note-template.md](start-here/note-template.md) or [lab-notes/lab-note-template.md](lab-notes/lab-note-template.md).
- Emphasize reasoning over raw dumps: objective, constraints, what worked, what did not work, lessons, and sanitization checklist.

---

## Markdown, Naming, and GitBook Sidebar Rules

- **Standard Markdown only:** Never use Obsidian wiki links (`[[Page]]` or `![[image.png]]`). Use standard relative links (`[Page](../folder/page.md)`) and store images inside the repo.
- **Filenames:** Lowercase `kebab-case` (`example-topic.md`), except section `README.md` files and root `SUMMARY.md`.
- **Adding a new page:**
  1. Place it in the matching topic folder.
  2. Add it to `SUMMARY.md` under the appropriate `##` section (for `## Active Directory`, place it inside the appropriate `01`–`05` group or as a nested child page).
  3. Every link in `SUMMARY.md` must point to a **unique** `.md` file (give parent group headings their own overview hub page rather than pointing to the first child page, so GitBook does not collapse entries).
  4. Verify all relative links resolve and all fenced code blocks are balanced.

---

## Source-to-Note Completeness & Pre-Push Gate

Whenever importing, converting, or refactoring notes from a source (HTML file, Markdown, or pasted text):

1. **Section-by-section audit:** Extract all headings, commands/tools, tables, and detection Event IDs from the source and verify each one is either included in the target note(s) or explicitly accounted for (relocated or intentionally omitted).
2. **Present the coverage checklist first:** Show the user a concise section-by-section verification summary and wait for approval before running `git push` (unless the user explicitly asks to push immediately after verification).
3. **Run local validation:** Execute `powershell -ExecutionPolicy Bypass -File scripts/validate-notes.ps1` before committing or pushing.

---

## Validation Checklist Before Finishing Edits

- [ ] Source-to-note completeness verified (all source sections, commands, tables, and Event IDs accounted for).
- [ ] No real secrets, flags, credentials, hashes, or internal hostnames/IPs introduced.
- [ ] Placeholders use `<UPPER_SNAKE_CASE>` consistently.
- [ ] Blank lines separate headings, prose, tables, and fenced code blocks.
- [ ] Fenced code blocks are balanced and use accurate language tags (`bash`, `cmd`, `powershell`, `text`, etc.).
- [ ] No Obsidian `[[...]]` links; relative `.md` links resolve to existing files.
- [ ] Any new note is added to `SUMMARY.md` with a unique `.md` target (never duplicating a child page URL).
- [ ] `scripts/validate-notes.ps1` passes with zero errors (enforced automatically by `.git/hooks/pre-push`).
