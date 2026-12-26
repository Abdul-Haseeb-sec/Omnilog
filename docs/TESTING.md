# Testing

Three separate checks answer three different questions:

| Check | Question | Size |
| --- | --- | --- |
| [Test suite](#test-suite) | Did a change break something? | 334 tests |
| [Scorecard](#scorecard) | Are known attacks caught and harmless activity left alone? | 39 cases |
| [Benchmark](#benchmark) | How well does it do on traffic it has never seen? | 33 sessions |

Only the benchmark measures accuracy. The other two use examples written for OmniLog, so passing them all says nothing about unseen traffic.

## Run everything

```bash
pip install -r requirements.txt pytest

python -m pytest tests/
python alarmcheck/run.py
python benchmark/run.py          # downloads about 135 MB the first time

cd dashboard
npm ci
npm run lint
npm run build                    # includes the type check
```

The tests need no network and never touch your saved reports.

On Windows, antivirus may block some tests, because they contain real attack commands as text.

## Test suite

| File | Tests | What it covers |
| --- | --- | --- |
| `test_accuracy.py` | 199 | Every type of detection, each with attacks that must be caught and similar harmless activity that must stay quiet. Also log formats, captures, Docker files and speed limits |
| `test_harness_unit.py` | 48 | Reading each log format, counting and thresholds, and how addresses are judged |
| `test_api_server.py` | 25 | API key, uploads, rate limit, saved tags and reports |
| `test_network_behaviour.py` | 23 | Dead and rotating control servers, small network sweeps, cloud names that look like DNS tunnels |
| `test_gap_fixes.py` | 11 | Past misses in logs: faked source addresses, odd date formats, hidden commands |
| `test_reliability.py` | 10 | A server killed mid-save, SSH on unusual ports, upload limit, deleting reports |
| `test_rules_and_incidents.py` | 7 | The examples inside each YAML rule, and joining alerts into incidents |
| `test_gap_fixes_pcap.py` | 4 | Past misses in captures: a signature split across packets, large UDP uploads |
| `test_infection_story.py` | 4 | How an infection arrived and when it started |
| `test_public_demo.py` | 3 | The public demo keeps nothing and shows nobody else's data |

Run one file with `python -m pytest tests/test_reliability.py -v`.

### Examples of what is checked

| Situation | Expected result |
| --- | --- |
| Several failed logins, then a success on the same account | Critical alert |
| Different people behind one office address mistype, then someone logs in | No such alert |
| `../../etc/passwd`, written plainly or disguised, in a web request | High alert |
| An email or web page that mentions a malware name | No malware alert |
| A computer calls a server that never answers, 300 times or more | Medium alert |
| Windows looks up `wpad` and fails | No alert |
| A damaged capture is uploaded | A clear error, with no server paths in it |
| The server is told to open to the network with no `API_KEY` | It refuses to start |

## Scorecard

`alarmcheck/run.py` sends 39 small labelled logs through the real engine: 27 attacks and 12 harmless ones. It prints each result and fails if one is wrong. All 39 currently behave as expected.

It also runs the known gaps and prints them as `MISSED`, so they stay visible. Today that is slow password guessing with a new user name and address each time.

## Benchmark

33 public sessions that were not used to build or adjust the rules:

| | Result |
| --- | --- |
| Infected computers flagged | 16 of 24 |
| Normal computers wrongly flagged | 2 of 9 |

How the sessions were chosen, every single result, and what the numbers do not show are in [benchmark/README.md](../benchmark/README.md).

## Checked against real recordings

OmniLog was also run on 23 public files from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/), [Security-Datasets](https://github.com/OTRF/Security-Datasets), [Zeek's test traces](https://github.com/zeek/zeek) and [Loghub](https://github.com/logpai/loghub). They are not included here.

| Files | Result |
| --- | --- |
| 10 Windows attack logs | The attack was flagged in all 8 that could be read. Windows antivirus blocked the other 2, so they were not analysed. |
| 2 password-guessing captures (FTP, SSH) | Both flagged |
| 2 Linux login logs from internet-facing servers | Password guessing flagged from 12 and 40 sources |
| 7 ordinary captures and logs | 6 quiet; 1 raised a single Low alert for repeated HTTP errors |
| 2 training captures with published answers ([2026-02-28](https://www.malware-traffic-analysis.net/2026/02/28/index.html) and [2026-11-10](https://www.malware-traffic-analysis.net/2026/11/10/index.html)) | Every question answered correctly: infected computer, MAC address, host name, user, and NetSupport RAT start time. The November capture led to the PowerShell download check |

**This is not an independent accuracy score.** These files were used to improve the detections. In both training captures the malware was NetSupport RAT, which OmniLog already had a signature for.

## Automatic checks

Every push to `main` and every pull request runs:

- **[CI](../.github/workflows/ci.yml):** the test suite and scorecard on Python 3.11 and 3.12, then the dashboard's lint, type check and build.
- **[Docker Smoke Test](../.github/workflows/docker-smoke-test.yml):** builds and starts the containers, uploads a log through the dashboard's address, checks that password guessing is found, and checks that the API key is enforced.

The benchmark is not automatic, because of its download. Run it when you change how network behaviour is judged.

## Not tested

Office networks with many people, HTTPS setups, Render and Hugging Face. See [KNOWN_GAPS.md](../KNOWN_GAPS.md).
