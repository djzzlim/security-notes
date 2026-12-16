# How to Use These Notes

Back to [Security Notes](../README.md)

## Purpose

This site is a working notebook, not a polished textbook. Pages should capture the repeatable parts of security work: how to approach a problem, which commands mattered, what the output meant, and what should be done differently next time.

## Public-content rule

This is a public GitBook. Before saving a page, remove or replace:

* Lab flags and challenge answers
* Passwords, hashes, tokens, and API keys
* Client names, internal hostnames, and private IP addresses
* Screenshots that reveal sensitive data
* Details from an assessment that is still active

Use placeholders:

```text
<TARGET_IP>
<USERNAME>
<PASSWORD>
<DOMAIN>
<REDACTED>
```

## Markdown conventions

Use standard Markdown so the same files work in GitBook, GitHub, and a text editor.

```markdown
[Page title](relative/path.md)
![Alt text](images/example.png)
```

Do not use Obsidian-style wiki links such as `[[Page]]` or `![[image.png]]` on this site.

## Page structure

Every substantial page should answer:

1. What was the objective?
2. What was the environment or constraint?
3. What was tried?
4. What actually worked?
5. Why did it work?
6. What should be remembered next time?

The [Note Template](note-template.md) provides a starting point.

## Adding a page

1. Create a Markdown file in the appropriate folder.
2. Add the page to [SUMMARY.md](../SUMMARY.md) so it appears in the sidebar.
3. Link to it from the relevant section index.
4. Preview the page in GitBook and check the links.

## Naming

Use lowercase, hyphen-separated filenames:

```text
methodology/engagement-workflow.md
cheatsheets/windows-ad.md
lab-notes/example-lab.md
```

Keep page titles readable and specific.

## Before publishing

* [ ] The page contains no secrets or target-identifying data
* [ ] Links resolve
* [ ] Images are stored inside the repository
* [ ] Commands use placeholders where needed
* [ ] The page is listed in `SUMMARY.md`
