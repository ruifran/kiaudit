# Security

KIAudit runs as root and records sensitive activity on a Mac. Security reports are welcome.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Please include what you found, how to reproduce it, and which version (`VERSION` in `kiaudit/kiaudit_daemon.py`)
you used. This is a personal project maintained in spare time; expect a reply within a few weeks.

## Scope

Relevant are, for example:

- ways for a process without root to make KIAudit miss or misattribute its actions,
- ways to make the root daemon read, write or execute something it should not (symlinks, injected input),
- secrets that end up in the logs despite the redaction rules,
- problems in the installer that could run unverified code as root.

Known limitations are listed in the README and in `docs/architektur.md` and are not vulnerabilities by themselves.

---

# Sicherheit (Deutsch)

Schwachstellen bitte **nicht als öffentliches Issue** melden, sondern über **Security → Report a vulnerability**
in diesem Repository. Bitte angeben, was du gefunden hast, wie es sich nachstellen lässt und welche Version
(`VERSION` in `kiaudit/kiaudit_daemon.py`) betroffen ist.
