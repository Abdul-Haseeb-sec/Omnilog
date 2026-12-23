# Contributing to OmniLog

Thank you for contributing to OmniLog. This guide outlines how to set up your
environment, follow version control conventions, test changes, and submit pull
requests.

## Local Setup

1. Clone the repository and create a virtual environment:

   ```bash
   git clone https://github.com/Abdul-Haseeb-sec/Omnilog.git
   cd Omnilog
   python -m venv .venv
   # Linux/macOS: source .venv/bin/activate
   # Windows PowerShell: .venv\Scripts\Activate.ps1
   pip install -r requirements.txt pytest
   ```

2. Install frontend dependencies:

   ```bash
   cd dashboard
   npm ci
   ```

3. Copy the configuration template if needed:

   ```bash
   cp .env.example .env
   ```

4. Run the API server and frontend in separate terminals:

   ```bash
   python api_server.py
   ```

   ```bash
   cd dashboard && npm run dev
   ```

## Version Control Conventions

### Branching

Create a dedicated branch from `main` for every change:

- `feat/<short-name>` — new detection, parser, API endpoint, or UI capability
- `fix/<short-name>` — bug fix or false-positive reduction
- `docs/<short-name>` — documentation updates
- `chore/<short-name>` — CI, dependency, or tooling maintenance

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<scope>): <short imperative summary>
```

Examples:

- `fix(parser): ignore weak heuristic malware matches`
- `feat(dashboard): add victim and C2 columns to CSV export`
- `docs(readme): document local MAC resolution rules`

### Pull Requests

1. Keep pull requests focused on one logical change.
2. Never commit runtime or sensitive files (`.env`, `reports/`, `threat_intel.json`, `intel_cache.json`, `*.pcap`, `node_modules/`, `dist/`).
3. Ensure all verification checks pass before requesting review.

## Verification Checklist

Run these from the repository root before opening a pull request:

```bash
python -m pytest tests/ -v
python alarmcheck/run.py
cd dashboard && npm run lint && npx tsc --noEmit && npm run build
```

When adding or changing a detection:

1. Add a labelled positive case (and a benign negative case) to `alarmcheck/run.py`.
2. Verify `python alarmcheck/run.py` passes with no unexpected false alarms.
3. Document any known limitations honestly in `README.md` or `CHANGELOG.md`.

## Reporting Bugs

Use the Bug Report issue template and include:

- OmniLog version or commit SHA
- Input file format (sanitized sample if safe to share — never upload real credentials or private captures publicly)
- Expected vs. actual alert output or error message
