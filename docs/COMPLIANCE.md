# Compliance mapping

This table shows which controls the prototype **touches**. It is not a compliance claim: PCI DSS
applies to systems that handle card data, and BankGuard has none.

| BankGuard control | PCI DSS v4.0.1 | NIST CSF 2.0 | Covered? |
|---|---|---|---|
| Passwords stored with bcrypt | 8.3.2 authentication factors unreadable in storage and transmission | PR.AA-01, PR.DS-01 | Storage yes. Transmission **no**: the demo uses plain HTTP on one computer |
| Analyst passwords of 15 or more characters, with letters and numbers | 8.3.6 at least 12 characters, with letters and numbers | PR.AA-01 | Yes |
| Analyst account locked for 30 minutes after 10 failures | 8.3.4 lock after at most 10 attempts, for at least 30 minutes | PR.AA-03 | Yes |
| One-time code at every analyst login | 8.4.2 multi-factor authentication for access to card systems | PR.AA-03 | Partly. The demo prints the code in the bank's window, a real bank sends it to a second device |
| Analysts are signed out after 15 minutes without a click, and after 8 hours in any case | 8.2.8 log in again after 15 idle minutes | PR.AA-03 | Yes. The automatic refresh of the page does not count as activity |
| Analyst pages only for analysts | 7.2.1, 7.2.2 access follows the job, with as few rights as possible | PR.AA-05 | Yes, with two roles |
| Every login and transfer logged, including failures | 10.2.1 audit logs are active, 10.2.1.4 failed access attempts are logged | PR.PS-04 | Yes |
| Protection of the log | 10.3.2 log files cannot be changed by individuals | PR.PS-04 | **No.** Anyone with access to the database file can edit it |
| Automatic scoring of the log | 10.4.1.1 automated log reviews | DE.CM-09, DE.AE-02, DE.AE-03 | Yes |
| Alerts for the analyst | 10.4.1 logs reviewed at least once a day | DE.AE-06, RS.MA-02 | The tool is there, the daily habit is up to people |
| Freezing risky transfers | 12.10.1 a plan for responding to incidents | RS.MI-01 | Partly. There is a reaction, but no written plan with names and phone numbers |
| Shutting an attacker out when nobody answers | 12.10.1 | RS.MI-01 incidents are contained | Yes, for critical cases. It can be undone |
| Origin of an attack: network, owner, receiving account | 12.10.1 | RS.AN-03 what has taken place, and the root cause | Partly. It finds the network, not the person |
| Evidence file with exact times, ports and a fingerprint | 12.10.1 | RS.AN-07 incident data is collected, its integrity preserved | Partly. The fingerprint shows changes made after the download, not changes in the database |
| Contact for the authorities | 12.10.1 | RS.CO-02 stakeholders are notified | **No.** It names the helpline, but a person has to report |
| Incident report | 12.10.1 | RS.AN-03 | Draft only, a human checks it |
| Input checks and cleaning, parameterised queries, Bandit | 6.2.4 techniques against common software attacks | PR.PS-06 | Yes |
| Limits for every request, protection against floods | not a PCI DSS topic, which protects card data and not opening hours | PR.IR-04 enough capacity to stay available, DE.CM-01 network services are monitored | Partly. It handles floods that reach the server, not those that fill the internet line |
| pip-audit | 6.3.1 find known weaknesses, 6.3.3 install critical patches within a month | ID.RA-01 | Yes, run by hand |

**Customers are different.** PCI DSS says Requirement 8 does not apply to accounts used by consumers.
So customers follow NIST SP 800-63B-4 instead: 15 characters, no easy passwords, no rule about
letters and numbers. They are never locked out, because an attacker could use that against them.

## State Bank of Pakistan

Real banks in Pakistan also follow the State Bank. These points fit this project. We read the circulars
through a summary tool, so open the originals before you quote them.

| BankGuard control | Circular |
|---|---|
| More proof when the risk score is higher, transactions or accounts stopped in time | [BPRD Circular No. 04 of 2023, Annex](https://www.sbp.org.pk/bprd/2023/C4-Annex.pdf), section D |
| Online payments are watched day and night | [PSD Circular No. 09 of 2018](https://www.sbp.org.pk/circulars/psd-circular-no-09-of-2018) |

## How the numbers were checked (27 December 2026, the RS numbers again on 29 December, PR.IR-04 and DE.CM-01 on 31 December)

| Numbers | Official document used |
|---|---|
| PCI DSS 6.2.4, 6.3.1, 6.3.3, 7.2.1, 7.2.2, 8.2.8, 8.3.2, 8.3.4, 8.3.6, 8.4.2 | [SAQ D Merchant, v4.0.1](https://treasurer.nebraska.gov/tm/pci-dss/documents/PCI-DSS-v4-0-1-SAQ-D-Merchant-Tyler.pdf) |
| PCI DSS 10.2.1, 10.2.1.4, 10.3.2, 10.4.1, 10.4.1.1 | [SAQ A-EP, v4.0.1](https://umsystem.edu/sites/default/files/media/fa/treasurer/PCI-DSS-v4-0-1-SAQ-A-EP.docx) |
| PCI DSS 12.10.1 | [SAQ C, v4.0.1](https://umsystem.edu/sites/default/files/media/fa/treasurer/PCI-DSS-v4-0-1-SAQ-C.docx) |
| Requirement 8 and consumers | [Summary of changes to v4.0](https://listings.pcisecuritystandards.org/documents/PCI-DSS-v3-2-1-to-v4-0-Summary-of-Changes-r1.pdf) |
| All NIST CSF numbers | [NIST CSWP 29](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) |

SAQs are the official PCI questionnaires. They repeat the numbers and the wording of the standard. The
copies above are hosted by universities and a state office. In the paper, cite the standard itself:
PCI Security Standards Council, "PCI DSS v4.0.1", June 2024.

NIST SP 800-61 **Rev. 2 was replaced by Rev. 3 in April 2025**, so cite Rev. 3.
