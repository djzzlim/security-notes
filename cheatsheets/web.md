# Web

Back to [Cheatsheets](README.md)

## Initial Checks

```bash
curl -I http://<TARGET_HOST>/
curl -I https://<TARGET_HOST>/
```

Look at status codes, redirects, cookies, security headers, and server versions.

## Content Discovery

```bash
feroxbuster -u http://<TARGET_HOST>/ -w <WORDLIST>
ffuf -u http://<TARGET_HOST>/FUZZ -w <WORDLIST>
```

Use a wordlist and extension set appropriate for the application.

## Common Files

```text
/robots.txt
/sitemap.xml
/.well-known/
/crossdomain.xml
```

## Authentication

Test:

* Default and weak credentials where authorized
* Username enumeration through response differences
* Password reset behavior
* Session cookie flags and logout behavior
* Role and authorization boundaries

## Application Review

* Check every parameter for server-side validation
* Compare responses across roles and accounts
* Review error messages for implementation details
* Look for file upload, path traversal, and template injection surfaces
* Check API documentation and versioned endpoints

## Evidence

Record the full request and response, including headers, when a finding depends on them.

```http
GET /<PATH> HTTP/1.1
Host: <TARGET_HOST>
```
