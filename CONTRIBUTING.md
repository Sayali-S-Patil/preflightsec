# Contributing

Set up and run the tests:

```
python -m pip install -e .
python -m unittest discover -s tests
```

## Add a check

1. Describe it in `src/preflightsec/rules.py`. Write `why` and `fix` for someone who has never done security work.
2. Detect it in `web.py` (live site), `endpoints.py` (API routes) or `code.py` (other source code).
3. Add it to a topic in `checklist.py`.
4. Add a vulnerable example and a safe look-alike to the tests. Both are required, because false alarms teach people to ignore the report.

## Rules for checks

- Never write, delete, or submit data, guess passwords, or send load.
- Anything beyond an ordinary page request belongs behind `--active`.
- Never put a full secret or a user's data in a report.
- No runtime dependencies.
- Do not commit real keys, even expired ones. Build fake ones at runtime, as `tests/demo_site.py` does.

## Report a vulnerability in preflightsec

Use "Report a vulnerability" on the repository's Security tab. Please do not open a public issue.
