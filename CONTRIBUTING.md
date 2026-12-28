# Contributing

Small, tested improvements are welcome.

## Ground rules

- Keep the skill read-only by default and never execute reviewed content in tests.
- Use fictional data only. Never add a real secret, personal file, account detail or live malicious payload.
- Prefer standard-library code, no network and no new account/key requirement.
- Explain the risk a new rule catches and the false positives it may create.
- Update English and Brazilian Portuguese documentation when behavior changes.
- Run the fictional tests before proposing a change:

```bash
python3 tests/test_varredura.py
```

## Good proposals

- A missing risk category with a fictional fixture.
- A clearer verdict explanation.
- A false-positive reduction with context.
- Better evidence formatting that never repeats a secret or hidden instruction.
