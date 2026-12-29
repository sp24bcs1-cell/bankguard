# How BankGuard meets the course instructions

Text in [square brackets] is for Toman to write.

| Course instruction | Where it is covered |
|---|---|
| Real-world problem | Account takeover and fraudulent transfers in online banking (paper, section 1) |
| Own contribution | Toman asked for the origin of an attack, for protection when nobody is on duty, and for training on real-world behaviour. [Explain in your own words why, which waiting time and limits you chose, and what else you designed or changed.] |
| Role of AI, and the model or API used | See "Role of AI" below |
| Real data | Trained also on logins modelled on a real service, tested on real card payments and against 151 real attackers ([STANDARDS.md](STANDARDS.md), "Real data") |
| Practical implementation | Running API, attack simulator, dashboard with a live demo page, and tests (README, "Run the demo") |

## Role of AI

- **Detection:** Random Forest, Gradient Boosting and Isolation Forest from scikit-learn, trained on simulated sessions and on
  logins modelled on a real service.
  They give a score. Fixed limits on the final risk score decide what happens.
- **Incident reports:** `openai/gpt-oss-20b`, called through the Groq API. It gets masked facts and
  writes a draft. It never blocks anything. If it is unavailable, a template is used.
- **Development:** Claude (Anthropic) wrote the first version of the code, tests and documents.
  [Update this with what you reviewed, changed and wrote.]

## 6C competencies

| Competency | Evidence in this project |
|---|---|
| Coding | Python API, simulator, machine learning pipeline, statistics, dashboard, tests |
| Co-intelligence | The AI drafts the report and the analyst decides. How much the system may do alone depends on the risk and on whether somebody is on duty, and all of it can be undone |
| Cloud Skills | The weakest area. A cloud-hosted model (Groq) is called with the key in an environment variable, retries and a fallback, and the code is on GitHub. Nothing is deployed to a cloud. That is future work. |
| Cyber Security | Secure login and transfers, rules mapped to MITRE ATT&CK, STRIDE threat model, security tests, compliance mapping |
| Communication | Incident reports, system diagram, research paper, live demo |
| Creativity | Own attack simulator, combined risk score, one-time code only when risk is raised, degrees of acting alone, attack origins and evidence file, three attacks held out of training |
