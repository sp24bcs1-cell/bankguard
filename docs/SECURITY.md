# Threat model and security tests

## What we protect, and from whom

The threats are sorted with [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats),
Microsoft's checklist of six kinds of threat. Going through all six letters shows what is missing, too.

| STRIDE | Threat | Example in this project | Defence |
|---|---|---|---|
| **S**poofing: pretending to be someone else | Password guessing (T1110) | one account, many guesses | rate limit per IP and account, rule, ML |
| | Credential stuffing (T1110.004) | leaked list, many accounts | rate limit per IP, rule, ML |
| | Stolen password (T1078) | login from another continent | impossible-travel rule, ML, one-time code |
| | Stolen login (T1539) | a copied token pays from another computer | stolen-login rule, ML, tokens die after 15 minutes, signing out ends every login of that person |
| | Forged login token | edited JWT, `alg: none` | fixed algorithm, signature and expiry checked |
| | Weak password | "passwordpassword" | at least 15 characters, easy ones are refused |
| **T**ampering: changing data | Theft (T1657) | large transfer to a new payee | rule, ML, freeze until an analyst decides |
| | Double spending | two transfers at the same moment | balance check and deduction in one database step |
| | SQL injection | a username with `' OR 1=1 --` | parameterised queries, only simple characters in new usernames |
| | Script smuggled into the bank's website | a username that contains HTML | text is never used as HTML, and the browser may only run the bank's own scripts (Content-Security-Policy) |
| | Dangerous evidence file | a username that starts with `=` runs as a formula in Excel | such cells are marked as text |
| | AI makes something up | invented step in a report | AI only drafts, plain text display, human decides |
| **R**epudiation: denying it later | "I never sent that money" | customer or thief denies a payment | every login and payment is logged with time, address, port and device |
| | "The computer decided that" | nobody knows who released the money | every decision is stored with a name, automatic ones as BankGuard |
| **I**nformation disclosure: leaking data | Database theft | someone copies `bankguard.db` | bcrypt passwords, keyed hashes for one-time codes |
| | Data leak to the AI provider | username or IP in the prompt | masking plus a last check that blocks the request |
| **D**enial of service: keeping others out | Locking out a victim | attacker fails logins on purpose | limits are per IP **and** account, risky logins get a code, not a block |
| | Tricking the automatic protection | wrong passwords typed for a victim, to get them shut out | only accounts that were really entered are paused, a customer's own address is not blocked, everything can be undone |
| **E**levation of privilege: getting more rights | Customer acts as analyst | `GET /alerts` with a customer login | role check on the server |
| | Stolen analyst password | attacker releases frozen money | one-time code at every staff login, 30 minute lock after 10 failures |
| | Attack while nobody is on duty | theft at 3 in the morning | money is frozen at once, critical cases shut the visitor out by themselves |

**The gaps, by letter:**
- **S:** malware that also reads the one-time code. A stolen `SECRET_KEY` makes any login possible. A thief who
  copies the login *and* uses the customer's own connection and device name changes nothing we measure.
- **T and R:** anyone who can open the database file can change the log, and a dishonest analyst can release money.
- **I:** `/register` tells an attacker whether a username exists. The demo uses HTTP without encryption, on one computer.
- **D:** a flood of requests from many addresses. The limits here are per address, and a real bank needs protection
  in front of the server.
- **E:** nothing known beyond the points above.

**Only for the demo:** the attacker's desk on the bank's website shows passwords of demo customers without a
login. It exists only while `SIMULATION_MODE=1`, and the bank only listens to your own computer. With the
setting off, `/desk` answers 404 and the headers that fake an address are ignored. A test checks this.

## Results

Run on 29 December 2026 in a Linux sandbox with Python 3.13. Run them again on your own computer and
use your own output in the paper.

| Check | Command | Result |
|---|---|---|
| Automated tests | `python -m pytest -q` | 163 passed |
| Static analysis | `bandit -q -r app detection simulator ml web tools dashboard.py launcher.py` | no open findings, 10 false alarms marked in the code |
| Known vulnerabilities | `pip-audit -l` | 1 finding, see below |
| Live attacks | `python -m simulator.security_check` | 8 of 8 passed |

The live check covers SQL injection, requests without a login, a customer opening analyst pages,
forged tokens, brute force (10 guesses checked, then 429), response time for existing and unknown
usernames (359 ms and 341 ms), passwords in error messages and negative amounts.

**pip-audit finding:** Pillow 13.0.0, CVE-2026-137940. A crafted image plus one specific ImageMath
calculation can crash the program. No fixed version was listed on that date. Pillow comes in through
Streamlit and matplotlib. BankGuard never opens images from users and never uses ImageMath, so the
risk is accepted for now. Run `pip-audit -l` again before you hand in.

**Found in the first real AI report (28 December 2026):** Groq only received tokens such as `USER_1`,
never a name or an address. But the report said the transfer "was executed", although it was frozen.
The facts now say whether money has moved. The AI can still be wrong, so an analyst checks every report.

**Found while testing the dashboard (28 December 2026):** an attacker could try the username
`![x](http://their-server/x.png)`. The dashboard showed it as an image, so the analyst's browser
contacted the attacker's server. Such text is now shown as plain text, and a test checks it.

**Found while testing the automatic protection (29 December 2026):** an address counted as the customer's
own after a single login. A thief who got in once, weeks ago, would never have been blocked. Now it takes
logins on three different days.

**Found while building:** Streamlit listens on every network card by default, so anyone on the same
Wi-Fi could have opened the dashboard. `.streamlit/config.toml` now limits it to this computer.
