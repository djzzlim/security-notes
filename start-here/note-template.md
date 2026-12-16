# Note Template

Back to [Security Notes](../README.md)

> Copy this template into a new page, replace the placeholders, and add the page to `SUMMARY.md`.

## Context

| Item | Value |
|---|---|
| Date | `<DATE>` |
| Environment | `<LAB_OR_ENGAGEMENT_TYPE>` |
| Scope | `<SCOPE>` |
| Objective | `<OBJECTIVE>` |

## Summary

A short explanation of the problem, the path taken, and the result.

## Environment

Describe the systems, services, and constraints that mattered. Use sanitized names and placeholder addresses.

```text
Target: <TARGET_IP>
Host: <HOSTNAME>
Service: <SERVICE_AND_VERSION>
```

## Walkthrough

### 1. Reconnaissance

```bash
# commands used for discovery
```

What was learned from the output?

### 2. Enumeration

```bash
# commands used to enumerate users, shares, services, or applications
```

What was the useful finding?

### 3. Initial Access

```bash
# sanitized command or request
```

Why did it work?

### 4. Privilege Escalation

```bash
# sanitized command or check
```

What was the misconfiguration or weakness?

### 5. Result

Describe the impact without including flags, credentials, or client data.

## What Worked

* 

## What Did Not Work

* 

## Lessons

* 

## References

* 

## Sanitization Checklist

* [ ] Flags and answers removed
* [ ] Passwords, hashes, and tokens removed
* [ ] Client and host identifiers replaced
* [ ] Screenshots reviewed for sensitive data
* [ ] Commands use placeholders
