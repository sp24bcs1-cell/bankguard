# Compliance mapping

This table shows which controls the prototype **touches**. It is not a compliance claim: PCI DSS
applies to systems that handle card data, and BankGuard has none.

PCI DSS wording was checked against an online copy of v4.0.1 (withpci.pages.dev), and NIST CSF 2.0
against NIST CSWP 29. **Check every PCI number in the official PDF from pcisecuritystandards.org
before you hand in the paper.**

| BankGuard control | PCI DSS v4.0.1 | NIST CSF 2.0 | Covered? |
|---|---|---|---|
| Passwords stored with bcrypt | 8.3.2 strong cryptography makes authentication factors unreadable in storage and transmission | PR.AA-01, PR.DS-01 | Storage yes. Transmission no: the demo uses plain HTTP on one computer |
| Passwords of 12 or more characters | 8.3.6 at least 12 characters, with letters and numbers | PR.AA-01 | Length yes. The mix of letters and numbers is not enforced |
| Slowing down password guessing | 8.3.4 lock the user ID after at most 10 attempts, for at least 30 minutes | PR.AA-03 | Partly. We slow the attacker for a minute and do not lock the account, so attackers cannot lock customers out |
| One-time code for risky logins and transfers | 8.4 multi-factor authentication | PR.AA-03 | Partly. Only when the risk is medium or high |
| Analyst pages only for analysts | 7.2 access is defined and assigned | PR.AA-05 | Yes, with two roles |
| Every login and transfer logged, including failures | 10.2.1 audit logs are active, 10.2.1.4 invalid access attempts are logged | PR.PS-04 | Yes. The log is not protected against changes |
| Automatic scoring of the log | 10.4.1.1 automated mechanisms review audit logs | DE.AE-02, DE.AE-03, DE.CM-09 | Yes |
| Alerts for the analyst | 10.4.1 log review | DE.AE-06, RS.MA-02 | Yes |
| Freezing risky transfers | 12.10 respond to incidents | RS.MI-01 | Yes, inside the prototype |
| Incident report | 12.10 respond to incidents | RS.AN-03 | Draft only, a human checks it |
| Input checks, parameterised queries, Bandit | 6.2.4 techniques against common software attacks | PR.PS-06 | Yes |
| pip-audit | 6.3 find and fix known vulnerabilities | ID.RA-01 | Yes, run by hand |

Note: NIST SP 800-61 **Rev. 2 was replaced by Rev. 3 in April 2025**, so cite Rev. 3.
