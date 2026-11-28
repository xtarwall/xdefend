# Security Policy

## Reporting a vulnerability in xtarwall-defend
Found a security issue in the guard itself (a bypass of a rule, a way to make the guard block an innocent source, a
way to break the request it sits in, or anything that leaves your app that should not)? Please report it privately:
- Open a GitHub security advisory on this repository (Security, then "Report a vulnerability").

Please do not open a public issue for an unpatched vulnerability. We aim to acknowledge a report within a few
days and to agree a fix and disclosure timeline with you.

## Scope
This package is defensive only: it checks requests to your own app and, when you configure a console, reports what
it saw to that console. It never contacts the source of a request. Reports about the hosted console belong to the
same advisory channel.
