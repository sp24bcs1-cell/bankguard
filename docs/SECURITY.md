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
| | Extra input | `"role": "analyst"` smuggled into a registration, a number sent as text | unknown fields and wrong types are refused |
| | Faked log lines | a line break in a username writes a second line into the log | control characters and invisible letters become `?` |
| | Script smuggled into the bank's website | a username that contains HTML | text is never used as HTML, and the browser may only run the bank's own scripts (Content-Security-Policy) |
| | Dangerous evidence file | a username that starts with `=` runs as a formula in Excel | such cells are marked as text |
| | AI makes something up | invented step in a report | AI only drafts, plain text display, human decides |
| **R**epudiation: denying it later | "I never sent that money" | customer or thief denies a payment | every login and payment is logged with time, address, port and device |
| | "The computer decided that" | nobody knows who released the money | every decision is stored with a name, automatic ones as BankGuard |
| **I**nformation disclosure: leaking data | Database theft | someone copies `bankguard.db` | bcrypt passwords, keyed hashes for one-time codes |
| | Data leak to the AI provider | username or IP in the prompt | masking plus a last check that blocks the request |
| **D**enial of service: keeping others out | Flood from one computer (DoS) | thousands of requests per second | 100 requests in 10 seconds per visitor, then a break of 5 minutes |
| | Flood from many computers (DDoS) | 200 hijacked computers, each below every limit | signed-in customers and well-known addresses are served first, strangers share the rest |
| | Slow connections | 300 connections that never finish a sentence | 10 seconds for the first lines, 5 for the rest, 60 connections per address |
| | Huge requests | a login of 20 MB | refused above 8 KB, without reading it |
| | Locking out a victim | attacker fails logins on purpose | limits are per IP **and** account, risky logins get a code, not a block |
| | Tricking the automatic protection | wrong passwords typed for a victim, to get them shut out | only accounts that were really entered are paused, a customer's own address is not blocked, everything can be undone |
| **E**levation of privilege: getting more rights | Customer acts as analyst | `GET /alerts` with a customer login | role check on the server |
| | Stolen analyst password | attacker releases frozen money | one-time code at every staff login, 30 minute lock after 10 failures |
| | Attack while nobody is on duty | theft at 3 in the morning | money is frozen at once, critical cases shut the visitor out by themselves |

**The gaps, by letter:**
- **S:** malware that also reads the one-time code. A stolen `SECRET_KEY` makes any login possible. A thief who
  copies the login *and* uses the customer's own connection and device name changes nothing we measure.
- **T and R:** anyone who can open the database file can change the log, and a dishonest analyst can release money.
- **I:** `/register` tells an attacker whether a username exists. The demo uses HTTP without encryption, on one computer.
- **D:** a flood that is bigger than the bank's internet line. No program on the server can stop it, because the
  line is full before the requests arrive. A real bank needs its internet provider or a filtering service for that.
  During a flood, new customers and customers at a new place may also have to wait.
- **E:** nothing known beyond the points above.

**Only for the demo:** the attacker's desk on the bank's website shows passwords of demo customers without a
login. It exists only while `SIMULATION_MODE=1`, and the bank only listens to your own computer. With the
setting off, `/desk` answers 404 and the headers that fake an address are ignored. A test checks this.

## The door in front of the bank

Every request passes these steps before a password is checked or the database is asked. The cheapest step
comes first, because refusing must cost less than attacking. Sources: OWASP
[API4:2023 Unrestricted Resource Consumption](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/),
the OWASP cheat sheets for [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
and [Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html), and the
[guide to DDoS attacks by CISA, FBI and MS-ISAC](https://cisa.gov/resources-tools/resources/understanding-and-responding-distributed-denial-service-attacks).
They say what to limit. The numbers are our own choice, measured on this bank's website.

| Step | File | What it does |
|---|---|---|
| 1. Connection | `app/serve.py` | 60 open connections per address, 400 in total, 10 seconds to send the first lines |
| 2. Visitor | `app/shield.py` | 100 requests in 10 seconds. After 50 refusals in a row, a break of 5 minutes |
| 3. Everybody | `app/shield.py` | strangers together: 300 requests and 60 logins in 10 seconds. Customers do not wait for them |
| 4. Size and time | `app/shield.py` | 8 KB, and 5 seconds to send it |
| 5. Input | `app/schemas.py`, `app/clean.py` | only known fields, right types, allowed characters. The rest is refused (422) or cleaned for the log |
| 6. Action | `app/security.py` | own limits for logins, new accounts, payments, one-time codes, AI reports and evidence files |

**Before and after**, measured on 31 December 2026 with `python -m simulator.flood` (200 computers, 30 requests
at the same time, 12 seconds). Four real customers signed in during the flood:

| | Without the shield | With the shield |
|---|---|---|
| Requests from the attackers | 171 | 9,686 to 10,800 |
| Refused | 0 | about 99% |
| Customers got in after | 2.9 to 3.0 seconds | 0.4 to 0.5 seconds |

Without the shield the attackers sent fewer requests only because the bank was too busy to answer them. To repeat
the first column, add `SHIELD=0` to `.env` and restart the bank. Of 300 connections that say nothing, the old
version still held 300 after 12 seconds, and the new one 0.

A flood is one line in the database. Refused requests are not written to the log one by one, or the log
itself would fill the disk.

## Results

Run on 31 December 2026 in a Linux sandbox with Python 3.13. Run them again on your own computer and
use your own output in the paper.

| Check | Command | Result |
|---|---|---|
| Automated tests | `python -m pytest -q` | 193 passed |
| Static analysis | `bandit -q -r app detection simulator ml web tools dashboard.py launcher.py` | no open findings, 11 false alarms marked in the code |
| Known vulnerabilities | `pip-audit -l` | 1 finding, see below |
| Live attacks | `python -m simulator.security_check` | 12 of 12 passed |

The live check covers SQL injection, requests without a login, a customer opening analyst pages,
forged tokens, brute force (10 guesses checked, then 429), response time for existing and unknown
usernames (336 ms and 316 ms), passwords in error messages, negative amounts, input that does not
belong there, huge requests, guessed one-time codes, and too many requests from one computer.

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
