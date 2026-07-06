# Argus Attack Simulator

A replay/simulation harness that generates synthetic attack traffic — brute-force login storms, SQL-injection probes, port scans, and HTTP-flood bursts, plus a benign baseline — and feeds it through the **real** Argus ingest pipeline so detection can be demonstrated live and measured (does each attack fire, does benign traffic stay silent).

> Built at **Milestone M6**. This directly fulfills the original report's "simulated intrusion scenarios to evaluate system responsiveness, accuracy, and alert quality" goal.

## Run it

The simulator ships as a backend CLI command (implementation in [`backend/app/simulator/`](../backend/app/simulator/)):

```bash
cd backend
python -m app.cli simulate                    # ingest every scenario at once
python -m app.cli simulate --replay --speed 1 # pace scenarios for a live dashboard
```

It prints a per-scenario report (events ingested, alerts raised, and whether each attack was detected / benign stayed clean), and exits non-zero if any scenario misbehaves — so it doubles as an end-to-end detection check. Point `DATABASE_URL` at a throwaway SQLite file to avoid touching your working data.

See [`docs/DEMO.md`](../docs/DEMO.md) for the full walkthrough.
