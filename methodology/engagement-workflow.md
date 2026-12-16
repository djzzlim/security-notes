# Engagement Workflow

Back to [Methodology](README.md)

## 1. Scope and Authorization

Before touching a target, confirm:

* Written authorization and testing window
* In-scope hosts, domains, applications, and accounts
* Out-of-scope systems and prohibited techniques
* Emergency contacts and escalation path
* Data handling and evidence-storage requirements

Record assumptions explicitly. If something is unclear, stop and ask.

## 2. Reconnaissance

Build a target inventory before deep testing:

* Domains, subdomains, and certificates
* Public IP ranges and exposed services
* Email and identity-provider posture
* Technology fingerprints and third-party dependencies
* Public documents, repositories, and metadata

See [Reconnaissance](../scanning/reconnaissance.md) for a practical checklist.

## 3. Enumeration

Turn the inventory into usable detail:

* Service versions and configuration
* Authentication mechanisms and account policy
* Shares, directories, APIs, and application roles
* Trust relationships and network paths

Keep a running list of hypotheses and the evidence for each.

## 4. Initial Access

Choose the least disruptive path that proves impact. Prefer valid credentials, misconfigurations, and exposed management interfaces over noisy exploitation.

Document:

* Preconditions
* Attempts that failed
* The successful action
* The resulting access level

## 5. Privilege Escalation

Enumerate the local system and the surrounding identity plane:

* Users, groups, sudo rules, and privileges
* Services, scheduled tasks, and writable paths
* Secrets, keys, and credential stores
* ACLs, export definitions, and trust boundaries

Validate the impact of a finding before building a full exploit chain around it.

## 6. Lateral Movement

Only move laterally when it is in scope and necessary to demonstrate impact. Record:

* Source and destination
* Authentication material used
* Network path
* New access obtained

## 7. Evidence and Reporting

Capture enough evidence to reproduce the finding:

* Command or request
* Relevant output
* Timestamp
* Interpretation
* Risk and recommended remediation

Redact secrets and client identifiers from public notes.

## 8. Cleanup

Remove test accounts, uploaded files, scheduled tasks, and configuration changes where authorized. Confirm the environment is returned to its expected state.

## Review questions

* Did every finding have evidence?
* Was any action outside scope?
* Are the notes reproducible?
* Are secrets and client data removed from anything public?
