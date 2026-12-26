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
python -m pytest tests/
python alarmcheck/run.py
cd dashboard && npm run lint && npm run build
```

[docs/TESTING.md](docs/TESTING.md) explains what each test file covers. GitHub runs the same checks on every pull request.

## Add a Detection in One File

This is the easiest way to contribute, and needs no Python.

1. Copy [detections/web_shell.yml](detections/web_shell.yml) and change the title, description, `action`, `level` and `selection`.
2. Under `tests`, list records that must match and similar harmless ones that must not. The test suite runs them for you.
3. Run `python -m pytest tests/test_rules_and_incidents.py`.

`selection` compares fields of one record. Add `|contains`, `|gte`, `|lte`, `|gt`, `|lt` or `|exists` to a field name for other comparisons. `gte` under `correlation` is how many matches from one source raise the alert.

When adding or changing a detection in Python:

1. Add a labelled positive case (and a benign negative case) to `alarmcheck/run.py`.
2. Verify `python alarmcheck/run.py` passes with no unexpected false alarms.
3. If it looks at network behaviour, run `python benchmark/run.py --set practice` and check that no normal session gains an alert. Do not tune against the final set.
4. Document any known limitations honestly in `KNOWN_GAPS.md`, and add the detection to `docs/DETECTIONS.md`.

## Releases

Versions follow [Semantic Versioning](https://semver.org/). To release:

1. Move the `[Unreleased]` entries in `CHANGELOG.md` under the new version and date.
2. Set the same version in `dashboard/package.json` (`npm version <version> --no-git-tag-version`).
3. When both workflows pass on `main`, tag it: `git tag -a v<version> -m "OmniLog <version>"`, then push the tag.

## Reporting Bugs

Use the Bug Report issue template and include:

- OmniLog version or commit SHA
- Input file format (sanitized sample if safe to share — never upload real credentials or private captures publicly)
- Expected vs. actual alert output or error message
