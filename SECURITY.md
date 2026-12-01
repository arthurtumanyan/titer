# Security policy

## Supported versions

Security fixes are made for the latest release of titer. A fix is published as a new release; older releases are not changed.

## Reporting a vulnerability

A vulnerability is reported privately, not in a public issue or pull request:

- with the form "Report a vulnerability" under the Security tab of the repository, or
- by e-mail to arthurtumanyan@gmail.com.

A useful report names the version (`titer -V`), the configuration and the rules that matter, the steps that reproduce the problem and what an attacker gains by it. A proof of concept is welcome.

A report is acknowledged within seven days. The fix, its release and the time of the public disclosure are agreed with the reporter, who is credited in the release notes unless that is not wanted.

## Scope

Clients, upstream servers, the traffic titer reads and every network source of rules or logins are untrusted input: a crash, a memory error, a bypass of a rule or of the sandbox, or a leak of data caused by any of them is in scope. The configuration files and the administrator of the machine are trusted.
