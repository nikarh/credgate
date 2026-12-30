# Security

credgate holds credentials so that other processes of the same user can use them without reading them. A way to read
a secret, to get a request or a query past the rules (or a write past a read-only database or upstream), or to call
it as another user or from a web page is a security issue. What it does not protect against is listed in the
[README](README.md#how-it-is-protected).

Please report it privately, through
[GitHub's vulnerability reporting](https://github.com/nikarh/credgate/security/advisories/new), not in a public
issue. Include the config (without secrets) and how to reproduce it.
