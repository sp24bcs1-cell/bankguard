# How BankGuard meets the course instructions

Text in [square brackets] is for Toman to write.

| Course instruction | Where it is covered |
|---|---|
| Real-world problem | Account takeover and fraudulent transfers in online banking (paper, section 1) |
| Own contribution | [Say which rules, risk formula and features you designed or changed, and why.] |
| Role of AI, and the model or API used | See "Role of AI" below |
| Tested on real data | Real card payments, and logins modelled on a real service ([STANDARDS.md](STANDARDS.md), "Real data") |
| Practical implementation | Running API, attack simulator, dashboard with a live demo page, and tests (README, "Run the demo") |

## Role of AI

- **Detection:** Random Forest and Isolation Forest from scikit-learn, trained on simulated sessions.
  They give a score. Fixed limits on the final risk score decide what happens.
- **Incident reports:** `openai/gpt-oss-20b`, called through the Groq API. It gets masked facts and
  writes a draft. It never blocks anything. If it is unavailable, a template is used.
- **Development:** Claude (Anthropic) wrote the first version of the code, tests and documents.
  [Update this with what you reviewed, changed and wrote.]

## 6C competencies

| Competency | Evidence in this project |
|---|---|
| Coding | Python API, simulator, machine learning pipeline, statistics, dashboard, tests |
| Co-intelligence | The AI drafts the report and the analyst decides: confirm the attack or mark a false alarm |
| Cloud Skills | The weakest area. A cloud-hosted model (Groq) is called with the key in an environment variable, retries and a fallback, and the code is on GitHub. Nothing is deployed to a cloud. That is future work. |
| Cyber Security | Secure login and transfers, rules mapped to MITRE ATT&CK, threat model, security tests, compliance mapping |
| Communication | Incident reports, system diagram, research paper, live demo |
| Creativity | Own attack simulator, combined risk score, one-time code only when risk is raised, an attack held out of training |
