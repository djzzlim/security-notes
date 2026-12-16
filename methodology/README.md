# Methodology

Back to [Security Notes](../README.md)

A repeatable workflow for authorized security testing. Adapt the depth and order to the scope, but keep the reasoning consistent.

| Phase | Page | Focus |
|---|---|---|
| 1 | [Engagement Workflow](engagement-workflow.md) | Scoping, execution order, evidence, and reporting |
| 2 | [Reconnaissance](../scanning/reconnaissance.md) | Discovery, enumeration, and building a target picture |

## Core principles

* Confirm authorization and scope before testing.
* Prefer the simplest explanation and the least invasive test.
* Record the command, the output, and the interpretation together.
* Separate confirmed findings from hypotheses.
* Stop and reassess when a path becomes noisy, risky, or out of scope.
* Sanitize every public note before publishing.

## Suggested order

```text
Scope
  -> Reconnaissance
  -> Enumeration
  -> Initial access
  -> Local privilege escalation
  -> Lateral movement
  -> Evidence and reporting
  -> Cleanup
```

Not every engagement needs every phase. The value is in knowing why a phase was skipped or repeated.
