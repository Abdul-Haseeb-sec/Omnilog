# Benchmark

How often does OmniLog notice an infected computer, and how often does it accuse a normal one?

## Result (26 December 2026)

33 sessions that were not used to build or adjust the rules:

| | Before this benchmark | Now |
| --- | --- | --- |
| Infected computers flagged | 6 of 24 | **16 of 24** |
| Normal computers wrongly flagged | 4 of 9 | **2 of 9** |
| Infected computers with any alert, including Low | 15 of 24 | 18 of 24 |
| Normal computers with any alert, including Low | 4 of 9 | 4 of 9 |

"Flagged" means at least one alert of Medium or higher about that computer. Part of the gain comes from ranking alerts better, not from noticing more: some weak signs that were Medium are now Low, which is why the "any alert" rows moved less. Every session is listed in [results.csv](results.csv).

## Run it

```bash
pip install -r requirements.txt
python benchmark/run.py                  # downloads about 135 MB once, then takes about a minute
python benchmark/run.py --set practice   # the sessions used to improve the rules
```

It reads text logs only. No malware is downloaded.

## How the sessions were chosen

All sessions come from the [Stratosphere Laboratory](https://www.stratosphereips.org/datasets-overview) at CTU in Prague. Each records one computer that was either running malware or being used normally, as Zeek logs. The choice was made by position in their list, before seeing any result, and limited to sessions with 20 MB of logs or less:

- **Practice set (42):** malware captures 8, 16, 24 and so on in the list, the IoT-23 malware captures, and normal captures 20 to 32.
- **Final set (33):** malware captures 4, 12, 20 and so on, and the normal captures not in the practice set.

The first run on the practice set was poor: 7 of 31 infected computers flagged, and 10 of 11 normal ones flagged by mistake. The rules were improved using only that set (now 17 of 31 and 0 of 11), then frozen and committed before the final set was scored. A PowerShell download check and a filter for automatic Windows lookups were added afterwards, from a different source. Both sets were scored again and no result changed.

## What this does not tell you

- **The sample is small.** One session more or less moves the normal score by 11 points.
- **An alert is not a diagnosis.** It means something about the computer looked wrong, not that the malware was named.
- **The traffic is old and from a lab**, mostly 2013 to 2018, with one computer per session. An office network is busier and will behave differently.
- **Only network behaviour is tested.** Login, Windows and web attack checks are not.
- **The final set has now been used once.** Anyone who changes rules after reading its results needs a new set for a fair score.

Where the publisher does not name the infected computer, the busiest local address in the session is used.

## Credit

Stratosphere. (2015). Stratosphere Laboratory Datasets. https://www.stratosphereips.org/datasets-overview
