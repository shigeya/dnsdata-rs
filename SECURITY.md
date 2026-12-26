# Security Policy

## Supported versions

Security fixes are made in the latest release only. dnsdata-go, dnsdata-js and
dnsdata-rs are released together with the same version number; a flaw in one is
checked for, and fixed, in all three.

## Reporting a vulnerability

Please do not open a public issue or pull request for a security problem.

Report it privately on GitHub: open the
[Security advisories page](https://github.com/shigeya/dnsdata-rs/security/advisories)
of this repository and choose **Report a vulnerability**.

A report is easiest to act on with:

- the version or commit, and which implementation (Go, TypeScript or Rust);
- the query (name and type) and the DNS responses involved, or a test that
  shows the problem;
- the verdict you got and the one you expected.

You do not need to check the other two implementations.

## What to expect

We aim to answer within 7 days. When a report is confirmed, we prepare the fix
in private, release it in all affected implementations together, and publish a
GitHub security advisory that credits you unless you prefer otherwise.

## Scope

In scope: anything that makes the verifier report `secure`, `secure-nodata`,
`secure-nxdomain` or `insecure` for data that DNSSEC does not support, and
input that crashes the library or makes it use unbounded resources.

Not a vulnerability: `bogus` or `indeterminate` for correct data. Please open
an ordinary issue for that.
