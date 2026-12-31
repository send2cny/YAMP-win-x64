# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue:
<https://github.com/send2cny/YAMP-win-x64/security/advisories/new>

Include the YAMP version or commit, your Windows version, and the steps to reproduce the problem.

## Supported versions

Only the latest release and the `main` branch receive fixes.

## Scope

YAMP is a **development kit for one PC**. Do not use it as a public web server.

- `workspace/php/vulnerable-demo` is insecure on purpose, for teaching. Its flaws are not
  vulnerabilities; a way to reach it from another computer in the default setup is.
- The sample accounts, passwords and identity numbers in the demo applications are fictitious and
  public. Change them before you store anything real.
- Report flaws in bundled software (Apache, PHP, MariaDB and others) to its publisher. If YAMP
  installs an affected version or configures it unsafely, report that here.
