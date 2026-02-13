# Contributing Guide

Thank you for contributing to `sentinel-cyber-command-center`.

## Scope

This project focuses on defensive cybersecurity and monitoring workflows.

Do not submit features that enable offensive misuse, unauthorized intrusion, or malware-like behavior.

## Development Setup

```bash
python -m venv venv
source venv/bin/activate  # Linux/macOS
# or: venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

Run locally:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Branching and Pull Requests

- Create a feature branch from `main`.
- Keep commits focused and atomic.
- Open a pull request with:
  - context/problem,
  - implementation details,
  - test/validation notes,
  - impact/risk notes.

## Code Style

- Keep changes small and readable.
- Prefer explicit names over short abbreviations.
- Add comments only when logic is not obvious.
- Preserve multi-tenant and role-based checks in API changes.

## Testing Expectations

Before opening a PR:

- Ensure Python files compile:
  - `python -m py_compile app/main.py`
- Verify API starts and `/api/health` returns success.
- Validate impacted pages manually (`/`, `/cases`, `/siem-studio`, `/executive`).

## Security and Privacy

- Never commit secrets (`.env`, tokens, private keys).
- Never hardcode API keys.
- Keep authorization checks (`x-api-key`, role requirements) intact.
- Report vulnerabilities privately (see `SECURITY.md`).

## License

By contributing, you agree your contributions are governed by the project `LICENSE`.
