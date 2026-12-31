# Security

## Reporting a problem

Please report a security problem in private. Use "Report a vulnerability" on the Security tab of the repository, which opens https://github.com/dims/nudge/security/advisories/new. Please do not open a public issue for it.

A report is easier to act on when it names the commit you run, the flags nudge was started with, and the steps that show the problem. Leave tokens, client secrets and cookies out of the report.

Fixes go to the `main` branch. There are no older versions that get fixes.

## What nudge is meant to keep

- A visitor's GitHub token and the client secret of the OAuth app stay on the server. The browser gets a session cookie that page scripts cannot read.
- With the GitHub login, a visitor reads GitHub with their own token, and nudge never uses one visitor's token for another visitor's search.
- A search cannot leave the repositories that the operator allowed, whatever the query holds.
- A log line names an account by its numeric id, and it holds no login name, token, login code, cookie or query text.
- When a session ends, nudge deletes its token at GitHub.
- With `--require-login`, nudge refuses to start in a state that is unsafe for a public address. The README lists the conditions in the section "A public nudge".

A way around one of these points is a security problem.

## What the operator has to do

nudge serves plain http, so a public nudge needs an HTTPS proxy in front of it. The client secret belongs in the environment of the nudge process and in no file that others can read.
