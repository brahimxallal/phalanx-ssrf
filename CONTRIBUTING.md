# Contributing

Thanks for improving Phalanx.

## Ground Rules

- Use this project only for authorized testing.
- Do not add modules that target third-party systems without clear scope controls.
- Do not log or store raw secrets in findings or reports.
- Keep tests focused and runnable without real external targets.

## Local Checks

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m mypy src
python -m pytest
python -m build
```

## Pull Requests

Include:

- What changed.
- Why it is safe and useful.
- Tests or smoke checks run.
- Any operator-facing behavior changes.
