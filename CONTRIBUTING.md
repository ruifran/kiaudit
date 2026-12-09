# Contributing

Thanks for your interest. KIAudit is a small personal project; issues and pull requests are welcome.

- Code, comments and log messages are in German. Please keep it that way inside `kiaudit/`. The documentation in
  `docs/` is in English.
- `kiaudit/` must run on the `/usr/bin/python3` that ships with macOS (Python 3.9) and use only the standard
  library. No third-party packages, no network access.
- Run `bash tests/alle_tests.sh` before you open a pull request. If you change the output on purpose, regenerate the
  references with `bash tests/alle_tests.sh --neu` and explain the change.
- New agent? Add a profile to `kiaudit/agenten.conf` and, if possible, a test case.
- Never commit real `eslogger` recordings. They contain file and program names of the whole machine. Reduce and
  anonymise them with `tests/werkzeuge/reduzieren.py` and check the result by hand.
- After changing anything in `kiaudit/`, update `kiaudit/PRUEFSUMMEN.sha256`:
  `cd kiaudit && shasum -a 256 $(awk '{print $2}' PRUEFSUMMEN.sha256) > PRUEFSUMMEN.sha256`

Deutsch: Beiträge sind willkommen. Code und Meldungen bleiben deutsch, nur Python-Standardbibliothek (3.9),
vor einem Pull Request `bash tests/alle_tests.sh` laufen lassen.
