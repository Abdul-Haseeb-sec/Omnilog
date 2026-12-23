## Summary

Describe what changed and why.

## Type of Change

- [ ] Bug fix
- [ ] New detection or parser capability
- [ ] Dashboard / UI change
- [ ] Documentation
- [ ] CI / tooling / maintenance

## Verification

- [ ] `python -m pytest tests/ -v`
- [ ] `python alarmcheck/run.py`
- [ ] `cd dashboard && npm run lint && npx tsc --noEmit && npm run build`

Paste relevant output or screenshots below.

## Checklist

- [ ] No secrets, `.env`, `reports/`, `threat_intel.json`, or raw captures committed.
- [ ] New or changed detections include positive and negative cases in `alarmcheck/run.py`.
- [ ] Known limitations or breaking changes are documented.
