# Where every number comes from

Each limit in `detection/` comes from a published source, chosen **before** the final experiments
were run (see the commit "Base rules, risk formula and features on published standards"). Sources
were read on 27 December 2026. "Adapted" means the source uses the number in a slightly different way.

There is no single official standard that says "this is a bank attack". These are the published
defaults of large vendors, regulators and NIST, which is what banks themselves start from.

## Rules (`detection/rules.py`)

| Rule | Our limit | Source | Exact match? |
|---|---|---|---|
| Brute force, T1110 | 10 failed logins on one account in 15 minutes | [Microsoft security baseline 10/15/15](https://learn.microsoft.com/fr-fr/archive/blogs/secguide/configuring-account-lockout). PCI DSS 8.3.4 also allows at most 10 | Yes |
| Credential stuffing, T1110.004 | one IP fails on 10 accounts in 10 minutes | [Elastic detection rule](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/azure/credential_access_entra_id_brute_force_activity): 10 or more users within 600 seconds | Adapted. Elastic also expects several IPs, we count per IP |
| Impossible travel, T1078 | faster than 805 km/h | [Okta default](https://help.okta.com/oie/en-us/Content/Topics/security/behavior-detection/type-behavior-detection.htm) (500 mph) | Yes |
| | and the country **and** device are new | [Microsoft Defender](https://learn.microsoft.com/en-us/defender-cloud-apps/anomaly-detection-policy#impossible-travel) ignores VPNs and places the user often visits. [FFIEC 2021](https://www.fdic.gov/sites/default/files/2024-03/fil21055a.pdf) calls location or device checks ineffective when used alone | Adapted |
| Stolen login, T1539 | a payment from a device **and** an address that never logged in | [Elastic detection rule](https://www.elastic.co/guide/en/security/8.19/multiple-device-token-hashes-for-single-okta-session.html): one login used by several devices and several addresses. [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) calls such a change a very good sign of a hijacked session | Adapted. Elastic waits for 4 devices, we act at the first payment |
| Abnormal transfer, T1657 | modified z-score above 3.5 | [NIST e-Handbook, Iglewicz and Hoaglin](https://itl.nist.gov/div898/handbook/eda/section3/eda35h.htm) | Yes, on the logarithm of the amount |
| | and the payee is new | [EU rules 2018/389, Article 18](https://www.legislation.gov.uk/eur/2018/389/article/18): abnormal spending pattern of the payer | Adapted. The new payee is our own second condition |

A device counts as new when it is not in the last 20 successful logins, a country when it is not in
the last 10. Both are Okta defaults.

## Risk score (`detection/risk.py`)

| Part | Source |
|---|---|
| strength = impact × confidence / 100 | [Splunk's formula for its published detections](https://helga.circl.lu/CIRCL/splunk_security_content/wiki/6.1-%E2%80%90-How-are-risk-score-calculated-for-RBA) |
| impact 100, 80, 50, 20 | "very high", "high", "moderate", "low" from [NIST SP 800-30 Rev. 1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf). **Where each rule sits on that scale is our judgement** |
| confidence | measured: how often the rule was right in the training data |
| limits 40, 70 and 90 | [CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document): medium starts at 4.0, high at 7.0, critical at 9.0. CVSS rates software flaws, so we borrow the levels, not the method |
| noisy OR to combine everything | a known way to join independent evidence. No standard prescribes it |

## Acting alone and evidence (`app/guard.py`, `app/evidence.py`)

| Part | Source |
|---|---|
| the system may contain an attack by itself, and a person can also do it by hand | [NIST SP 800-61 Rev. 3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf), RS.MI-01 |
| risk-based extra checks, and stopping transactions or accounts in time | [State Bank of Pakistan, BPRD Circular No. 04 of 2023, Annex](https://www.sbp.org.pk/bprd/2023/C4-Annex.pdf), section D |
| watching online payments day and night | [State Bank of Pakistan, PSD Circular No. 09 of 2018](https://www.sbp.org.pk/circulars/psd-circular-no-09-of-2018) |
| port number and exact time in UTC for every step | [RFC 6302](https://www.rfc-editor.org/rfc/rfc6302): many customers can share one address, so the address alone is not enough |
| 5 minutes to wait, 24 hours to block, 3 days before an address counts as "home" | **our judgement**, no standard prescribes these numbers |

We read the two State Bank circulars through a summary tool. Open the originals before you quote them.

How often acting alone goes wrong was measured with the live model on three new simulated banks
(`ml/night_watch.py`), after every step of a visit:

| Visits | Code needed | Money held | Shut out |
|---|---|---|---|
| 25,030 honest | 1.5% | 0.3% | 5 visits (0.02%) |
| 795 known attacks | 95% | 91% | 84% |
| 733 tries of the held-out attack | 39% | 1% | 1% |

## Features (`detection/features.py`)

| Source | What it asks for | Our features |
|---|---|---|
| [EU rules 2018/389, Article 18](https://www.legislation.gov.uk/eur/2018/389/article/18) | spending pattern, payment history, location, device of the payer | `new_device`, `new_country`, `travel_kmh`, `unusual_hour`, `amount_ratio`, `amount_z`, `new_payee` |
| [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators), rate limiting | IP address, location, timing of requests | `median_gap_s`, `ip_failed_accounts_1h`, `login_to_transfer_s` |
| [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | tie a login to the address and browser it came from | `login_moved` |
| [FFIEC 2021](https://www.fdic.gov/sites/default/files/2024-03/fil21055a.pdf) | failed logins, number of transactions, changes in behaviour | `login_attempts`, `failed_share`, `accounts_tried`, `account_failures_24h`, `transfers` |

## Passwords and staff logins (`app/`)

Customers follow NIST, staff also follow PCI DSS. The two disagree on one point: PCI DSS 8.3.6 wants
letters and numbers, NIST forbids such rules. PCI DSS is written for people who work with card data,
so only staff get that rule.

| Control | Customers | Analysts |
|---|---|---|
| Length | 15 (NIST SP 800-63B-4, password as only factor) | 15 |
| Easy passwords refused | yes, with zxcvbn (NIST asks for a blocklist) | yes |
| Letters and numbers | no | yes (PCI DSS 8.3.6) |
| Lockout | no, or anyone could lock a customer out. Rate limit and one-time code instead | 30 minutes after 10 failures (PCI DSS 8.3.4) |
| One-time code | when the risk is 40 or more | always (PCI DSS 8.4) |
| Login expires | 15 minutes | after 15 idle minutes (PCI DSS 8.2.8), at the latest after 8 hours (our choice: one shift) |

## What this changed

Both versions scored on the same simulated events, repeated cross-validation:

| | First version | Standards version |
|---|---|---|
| Rules only, F1 | 0.65 | 0.73 |
| Hybrid, F1 | 0.72 | 0.87 |
| Hybrid, normal sessions disturbed | 3.0% | 1.1% |
| Rules only, attacks found | 79% | 65% |

The last line is the price: stricter rules miss more attacks. The models find those.

## Real data

| Data | What was tested | Result |
|---|---|---|
| 283,726 card payments, 473 frauds ([ULB](https://doi.org/10.1109/TNNLS.2017.2736643)) | the two models and the limit of 40 | F1 0.83, and 0.79 when trained on day 1 and tested on day 2 |
| 128,785 login sessions, 86 confirmed takeovers ([Wiefling et al.](https://doi.org/10.1145/3546069), CC BY 4.0) | login rules, login features, both models | rules found 2 of 86. The models, trained on this data, found 46% and disturbed 3.7% of normal logins |

| 151 real attackers with 1,484 passwords, on two real servers ([loghub](https://github.com/logpai/loghub), [Elastic](https://github.com/elastic/examples)) | the live model, never trained on them | noticed 21 attackers, who made 58% of all tries. 3 of the 5 real users would have needed a code |

**What the live model learned from.** Since 29 December it learns from the simulated bank and from the
login data together (`ml/both_worlds.py`, 25 folds, limit 40):

| Tested on | Simulator only | Both |
|---|---|---|
| Login data: takeovers found / normal logins disturbed | 43% / 2.7% | 68% / 4.0% |
| Simulated bank: attacks found / normal visits disturbed | 97% / 1.1% | 96% / 1.4% |
| Simulated bank: F1 | 0.87 | 0.84 |
| Held-out attack: found | 55% | 41% |

Before the run we wrote down when we would switch: at most 0.02 less F1 on the simulated bank, and half the
false alarms on the login data. Neither came true, so by our own rule the old model should have stayed.
We switched anyway, because the project should learn from real behaviour and finds many more takeovers
there. That choice was made after seeing the numbers, so say so when you present them. To go back:
`python -m ml.train --simulator-only`. The tables in the paper that compare rules, ML and hybrid still use
the simulator only.

The login data keeps the behaviour of a real service, but its values were replaced by artificial ones
before publication. **The most useful finding:** 80% of the real takeovers came from a new country,
against 1% of normal logins, but most happened long after the last real login, so nothing was
"impossible". A rule for new countries alone is the obvious next step. We noticed this after
looking at the data, so it needs to be tested on other data before anyone believes it.
