# BankGuard

Hybrid rule and machine learning detection of account takeover and fraudulent transfers for a mock
banking API. Semester project, cyber security. **All customers, attacks and money in
the demo are synthetic.** The live model also learned from logins modelled on a real service, and it was
tested against 151 real attackers.

![Attack sessions detected by rules, ML and the hybrid](results/fig2_recall_by_attack.png)

## What it does

1. A mock bank API logs every login and transfer.
2. A detection engine turns each client session into 16 behaviour measurements.
3. Five rules mapped to MITRE ATT&CK and three models (Random Forest, Gradient Boosting, Isolation Forest) judge them.
4. Both are merged into a risk score from 0 to 100, and the bank reacts:

| Risk | Response |
|---|---|
| 0 to 39 | allow |
| 40 to 69 | ask for a one-time code |
| 70 to 89 | freeze the transfer and alert the analyst, however long the answer takes |
| 90 to 100 | the same, and if nobody answers in time: end the logins, pause payments, block the address |

5. The analyst sees the alert in a dashboard, can ask for a written incident report, and decides.
   The report is drafted by a language model that only sees masked data and never blocks anything.
6. Every case shows where the attack came from: the network, its owner, and the account the money was
   going to. One button packs the evidence for the authorities.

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
python -m ml.ablation
python -m ml.replicate
python -m ml.figures
python -m ml.train
python -m ml.night_watch
```

More experiments use data that is not simulated (sources: [STANDARDS.md](docs/STANDARDS.md)):

```
python -m ml.real_logins
python -m ml.both_worlds
python -m ml.model_ablation
python -m ml.real_attacks
python -m ml.real_cards
```

The last one downloads 150 MB once and takes several minutes.

Tables and charts are written to `results/`. The random seed is fixed, so you should get the same
numbers as in the paper. Other library versions can shift the last digits.

## Run the demo

Once: double-click `windows\Install desktop icon.bat`. After that, double-click **BankGuard** on the
desktop. It starts the bank and the dashboard and opens the browser. The first start also makes the
demo customers and asks you to choose an analyst login.

Keep the black window open: one-time codes appear there, and closing it stops everything.

| Page | What it is for |
|---|---|
| Overview | is the bank under attack, and what should happen next |
| Alerts | one case at a time: what happened, what to do now, where it came from, the evidence, the AI report |
| Attack origins | a world map of real attackers and of this bank's cases, and who runs any internet address |
| Protection | who is on duty, what BankGuard may do alone, buttons to undo it, and floods of requests |
| Live demo | start a normal customer or one of the five attacks with a button, by day or at night, or a flood from 200 computers |
| How it works | the idea in four steps, without technical words |
| Test results | the measured numbers from the folder `results`, simulated and real |

**Attack by hand:** http://127.0.0.1:8000 is the bank's own website. The dark desk beside it gives you what an
attacker would have: a customer's name, stolen passwords, a rented server abroad. You type the attack yourself
and watch the dashboard in a second window.

| File | What it does |
|---|---|
| `BankGuard.bat` | starts everything and opens the bank's website and the dashboard (the desktop icon points here) |
| `windows\Start server only.bat` | starts only the bank |
| `windows\Reset demo.bat` | a fresh month of demo history. Use it on the day you present |
| `windows\Update BankGuard.bat` | gets the newest version from GitHub and installs what it needs |

The same without the icon, each in its own window with `(venv)` active:

```
python -m app.serve                                (the bank and its website, also shows the one-time codes)
streamlit run dashboard.py                         (the dashboard)
python -m simulator.live_attack brute_force        (attacks, see --help for the others)
python -m simulator.security_check                 (security tests against your own API)
python -m simulator.flood                          (200 computers flood your own bank, 12 seconds)
```

The demo history is a month of simulated customers and 15 simulated attacks. Every event went through
the real detector, which raised a case for 14 of the 15 when we tried it. It also raised 18 false alarms.

To test one real AI report, get a free key at [console.groq.com/keys](https://console.groq.com/keys),
add the line `GROQ_API_KEY=your-key` to `.env`, and run:

```
python -m app.check_groq
```

## Where things are

| Path | Purpose |
|---|---|
| `app/` | the bank API: accounts, tokens, one-time codes, transfers, alerts, reports |
| `detection/engine.py` | turns events into sessions and measurements, used offline and live |
| `detection/rules.py`, `risk.py`, `features.py` | rules, risk formula, feature choice |
| `app/guard.py` | what BankGuard does when nobody answers, and how to undo it |
| `app/clean.py`, `app/schemas.py`, `app/shield.py`, `app/serve.py` | the door in front: clean input, limits for every request, floods, slow connections |
| `app/origin.py`, `app/evidence.py`, `detection/networks.py` | where an attack came from, the evidence file, who runs a network |
| `bank_site/`, `simulator/desk.py` | the bank's website, and the attacker's desk beside it |
| `simulator/` | normal customers, attacks, dataset, live attack player, security check |
| `dashboard.py`, `web/` | the dashboard: sign-in and menu, and one file per page |
| `launcher.py`, `BankGuard.bat`, `windows/` | start, stop and reset with a double-click |
| `ml/` | experiments, charts, training |
| `tests/` | automated tests |
| `docs/` | source of every limit, walkthrough, security notes, compliance mapping, course requirements and 6C |

## Limitations

- The simulator creates both the customers and the attacks, so its scores show how well the method
  works on this simulator. On logins modelled on a real service the results are clearly worse.
- `x-client-ip`, `x-device` and `x-country` are trusted only when `SIMULATION_MODE=1`. A real bank
  must take them from its own proxy and device checks.
- An address leads to a network, not to a person. Attackers use rented servers, VPNs and hijacked
  computers. Only the network's owner knows its customer, and only tells the authorities.
- The list of network owners is a copy from the day it was built (`tools/build_networks.py`), so it ages.
- Rate limits and session state live in the memory of one process.
- The protection against floods works inside the bank's own server. A flood that fills the whole internet
  line has to be stopped before it arrives, by the internet provider or a filtering service.
- There is no real SMS provider and no cloud deployment.

## Credits

The dashboard uses the font [Geist](https://github.com/vercel/geist-font) (SIL Open Font License, see
`static/geist-LICENSE.txt`). Its look follows the example dashboard of [shadcn/ui](https://ui.shadcn.com/examples/dashboard).

The list of network owners combines [IP address data by DB-IP](https://db-ip.com),
[RouteViews](https://www.routeviews.org) and the [NRO](https://www.nro.net), packaged by
[ip-location-db](https://github.com/sapics/ip-location-db) (CC BY 4.0). The coast lines of the map come from
Natural Earth through [world-atlas](https://github.com/topojson/world-atlas) (ISC). The logs of the real attackers
come from [loghub](https://github.com/logpai/loghub) and [Elastic](https://github.com/elastic/examples) (Apache 2.0).

## Use of AI

Claude (Anthropic) wrote the code, the tests and `rules.py`, `risk.py` and `features.py`, using
published limits. Update this section as you review and replace parts, so it always says who did what.
