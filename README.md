# BankGuard

Hybrid rule and machine learning detection of account takeover and fraudulent transfers for a mock
banking API. Semester project, cyber security. **All customers, attacks and money are synthetic.**

![Attack sessions detected by rules, ML and the hybrid](results/fig2_recall_by_attack.png)

## What it does

1. A mock bank API logs every login and transfer.
2. A detection engine turns each client session into 14 behaviour measurements.
3. Four rules mapped to MITRE ATT&CK and two models (Random Forest, Isolation Forest) judge them.
4. Both are merged into a risk score from 0 to 100, and the bank reacts:

| Risk | Response |
|---|---|
| 0 to 39 | allow |
| 40 to 69 | ask for a one-time code |
| 70 to 100 | freeze the transfer and alert the analyst |

5. The analyst sees the alert in a dashboard, can ask for a written incident report, and decides.
   The report is drafted by a language model that only sees masked data and never blocks anything.

## Set up (Windows Command Prompt)

```
cd /d C:\Projects\bankguard
venv\Scripts\activate
pip install -r requirements.txt
python -c "import secrets; open('.env','x').write('SECRET_KEY='+secrets.token_hex(32)+'\nSIMULATION_MODE=1\n')"
python -m pytest -q
```

If the `.env` command says `FileExistsError`, you already have one. Open it and check that it has
both `SECRET_KEY` and `SIMULATION_MODE=1`. For AI-written reports, also add `GROQ_API_KEY=...`.
Without a key the reports come from a template.

These commands are for Command Prompt. If your prompt starts with `PS`, you are in PowerShell: type
`cmd` and press Enter first. Install packages only when `(venv)` is at the start of the line.

## Run the experiments

```
python -m simulator.generate
python -m ml.evaluate
python -m ml.replicate
python -m ml.figures
python -m ml.train
```

Tables and charts are written to `results/`. The random seed is fixed, so you should get the same
numbers as in the paper. Other library versions can shift the last digits.

## Run the demo

```
python -m simulator.seed_demo
python -m app.create_analyst
```

Then use three windows, each with `(venv)` active:

```
uvicorn app.main:app                               (window 1: the bank, also shows the "SMS" codes)
streamlit run dashboard.py                         (window 2: the analyst dashboard)
python -m simulator.live_attack brute_force        (window 3: attacks, see --help for the others)
python -m simulator.security_check                 (window 3: security tests against your own API)
```

To start over, stop the bank, delete `bankguard.db` and run `seed_demo` again.

## Where things are

| Path | Purpose |
|---|---|
| `app/` | the bank API: accounts, tokens, one-time codes, transfers, alerts, reports |
| `detection/engine.py` | turns events into sessions and measurements, used offline and live |
| `detection/rules.py`, `risk.py`, `features.py` | rules, risk formula, feature choice |
| `simulator/` | normal customers, attacks, dataset, live attack player, security check |
| `ml/` | experiments, charts, training |
| `tests/` | automated tests |
| `docs/` | walkthrough, security notes, compliance mapping, course requirements and 6C |

## Limitations

- The simulator creates both the customers and the attacks, so the scores show how well the method
  works on this simulator, not on a real bank.
- `x-client-ip`, `x-device` and `x-country` are trusted only when `SIMULATION_MODE=1`. A real bank
  must take them from its own proxy and device checks.
- Rate limits and session state live in the memory of one process.
- There is no real SMS provider and no cloud deployment.

## Use of AI

Claude (Anthropic) wrote the code, the tests and the baseline versions of `rules.py`, `risk.py` and
`features.py`. Update this section as you review and replace parts, so it always says who did what.
