# Walkthrough for the viva

Read the files in this order. For each one, try to answer the questions **in your own words** before
you open the hints at the end. If you cannot explain a file, ask about it before you go on.

## Your part

The ideas of the project are in three small files. Every limit in them comes from a published source,
listed in [STANDARDS.md](STANDARDS.md). You must be able to say where each one comes from and why it
makes sense:

| File | What it decides |
|---|---|
| `detection/rules.py` | when each rule fires, and how bad it would be |
| `detection/risk.py` | how rules and ML become one number, and where the limits are |
| `detection/features.py` | what the models may look at |

A strong own contribution would be one change that YOU design, test and defend. The best candidate is
a rule for logins from a new country, because real takeovers look like that (see "Real data" in
STANDARDS.md).

**Do not tune on the final data.** If you try ten versions and keep the one with the best score, the
score is no longer honest. Build a second bank for experiments and look at the final data only once:

```
python -m simulator.generate --seed 7 --out data/dev
python -m ml.evaluate --data data/dev --out results/dev
```

## 1. The bank (`app/`)

Request path of a transfer: `main.py` checks the token and input, `monitor.py` logs and scores the
event, then the transfer is done, waits for a code, or is frozen.

1. Why store a bcrypt hash instead of the password, and what does the salt do?
2. What is inside a JWT, and what stops someone editing it?
3. Why does login give the same error for a wrong username and a wrong password, and why is a dummy
   hash checked when the user does not exist?
4. Why does SQLAlchemy help against SQL injection?
5. Why does a risky login ask for a code instead of being blocked?
6. How does `execute()` stop the same money from being spent twice?

## 2. The engine (`detection/engine.py`)

Events with the same IP and device, with no gap over 30 minutes, form one session. The engine keeps
what is normal for each customer and compares the session with it.

7. Why does it learn only from `login_confirmed` and `transfer_completed`?
8. Why do the training data and the live API use the same engine?
9. What would go wrong if a feature used events from the future?

## 3. Simulator and experiments (`simulator/`, `ml/`)

10. Why are there forgetful customers, travellers and VPN users in the normal data?
11. Why are IP address and account number not features? What does the leaky baseline show?
12. Why 25 fold scores and not 5? Why is even that p-value only indicative, and what does
    `ml/replicate.py` add?
13. Always answering "normal" is right 95.1% of the time. Why is that useless, and which numbers do
    you report instead?
14. The three held-out attacks: what was found, what was missed, and why?
15. Why does a rule that is often wrong get a lower strength, and who decides how much lower?
16. The rules work well on the simulator but found only 2 of 86 real takeovers. Why?
17. Only 1 in 95,000 real logins is a takeover. What does that do to the precision?

## 4. The AI report (`app/report.py`)

18. What leaves your computer, and what does not?
19. What happens on a 429 answer, on a wrong key, and without internet?
20. Why must the language model not decide about blocking?

## 5. Acting alone and the origin of an attack (`app/guard.py`, `app/origin.py`, `app/evidence.py`)

These were your ideas, so expect most questions here. `guard.py` starts with the four degrees. A small
background thread looks every 3 seconds for critical cases that waited too long.

25. The money is frozen at once anyway. Why does BankGuard also need to act when nobody answers?
26. Why does it act alone only from 90, and not from 70?
27. Which two things does it never do, and why?
28. An attacker types wrong passwords for your account all night. Why are you not shut out?
29. What does an internet address tell you, and what not? Why is the receiving account often better?
30. Why does the evidence file hold the port number, the time in UTC and a SHA-256 fingerprint?

## 6. Learning from real behaviour (`ml/both_worlds.py`, `ml/real_attacks.py`, `ml/night_watch.py`)

31. What got better and what got worse when the model also learned from the login data?
32. By the rule written down before the test, the old model should have stayed. Why is it honest to
    switch, and only if you say this?
33. Why did BankGuard notice only 21 of 151 real attackers?

## 7. The dashboard (`dashboard.py`, `web/`)

`dashboard.py` signs the analyst in and builds the menu. Each page is one file in `web/`. The pages
only talk to the bank's API. `web/words.py` turns the measurements into plain sentences.

21. Why does the dashboard use the API and never open the database itself?
22. Why is a username shown as plain text, and what could an attacker do otherwise?
23. The page refreshes itself every 10 seconds. Why must that not keep the analyst signed in?
24. The demo history has 15 attacks, 14 real cases and 18 false alarms. What does that tell you?

## 8. The bank's website (`bank_site/`, `simulator/desk.py`)

The website is what a customer sees. It uses the same API as the simulator, so BankGuard judges a person
and a script in the same way. The dark desk beside it is not part of the bank: it hands out what a real
attacker would buy, such as stolen passwords and a rented server.

34. How can one laptop look like a computer in Brazil? Why would this trick not work on a real bank?
35. The website keeps the login in a variable and not in `localStorage`. What is the advantage?
36. A customer sees "on hold" but never the risk score. Why?
37. In "Stealing money", the login is allowed. Is that a mistake?

## 9. The parts that were added last (T1539, Gradient Boosting, ablation)

38. A thief copies the login of a customer. Why do the password and the one-time code not help?
39. The rule for stolen logins wants a new device AND a new address. Why not one of the two?
40. Random Forest and Gradient Boosting both use decision trees. What is the difference?
41. Why does BankGuard take the average of those two, and not count them as two separate signs?
42. What does the ablation show? Which group of measurements matters most?

## 10. The door in front (`app/shield.py`, `app/clean.py`, `app/serve.py`)

Every request passes this door before the bank does any work. Try it: scene 7 on the attacker's desk, or
the button on the Live demo page.

43. What is the difference between validating input and sanitizing it? Where does BankGuard do which?
44. Input is cleaned. Why does the bank still need parameterised queries?
45. What is the difference between DoS and DDoS? Why is a limit per computer not enough against the second?
46. How does the bank decide who is served first in a flood? Who has a disadvantage?
47. Why does the shield come before the password check, and not after it?
48. Which flood can this shield not stop, and who can?

## Hints

1. A stolen database does not reveal passwords. The salt makes equal passwords look different, so one
   precomputed table does not crack everyone.
2. Username and expiry, readable by anyone. The signature needs `SECRET_KEY`.
3. Otherwise an attacker learns which usernames exist, from the text or from the response time.
4. Values are sent separately from the SQL text, so input is never run as SQL.
5. Blocking would let an attacker lock out real customers by failing on purpose.
6. One UPDATE checks and deducts together. The second request finds too little money.
7. Otherwise an attacker's device would become "known" just by trying.
8. If the numbers were computed differently, the model would get inputs it was never trained on.
9. It is leakage: great scores in the test, and it cannot work live.
10. Without them every unusual event would be an attack, and the task would be far too easy.
11. They identify who attacked last time, not how attacks behave. See `cv_summary.csv` and
    `unseen_breakdown.csv`.
12. With 5 pairs the smallest possible two-sided p-value is 0.0625. The 25 folds share training data.
    The ten separate banks do not.
13. It finds no attack at all. Precision, recall, F1 and false-positive rate for the attack class.
14. Of the slow and the rotating stuffing, nearly nine in ten tries on a real customer were found, but no
    try on a made-up username. Those have no history, so nothing looks unusual. Of the split transfers, 80%
    were found.
15. A false alarm annoys an honest customer. The confidence is measured on training data as
    (right alarms + 1) / (all alarms + 2), so nobody has to guess it.
16. The simulator's attacker logs in minutes or hours after the customer. Real ones came days or weeks
    later, so the travel speed was possible. A simulator only contains what its author thought of.
17. Even with 0.3% false alarms there are hundreds of false alarms for every real one. This is the
    base-rate fallacy. It is why a medium risk only asks for a code and does not block.
18. Risk, counts, country, time and amounts leave. Usernames and IPs are replaced by tokens.
19. Retry up to three times if the wait is short, otherwise the template. Wrong key: template at once.
20. It can be wrong or be tricked, it is not repeatable, and nobody could explain the decision.
    A real example: our first report said a frozen transfer "was executed".
21. The permission checks are in the API. A second way to the data would need the same checks again.
22. Attackers choose the usernames they try. As Markdown, one could load an image from their server.
23. Otherwise an unlocked computer would stay signed in all day. Only real clicks extend the login.
24. One attack was missed. No detector finds everything, and a dashboard can only show what was detected.
    The false alarms show the base-rate problem: honest visits are so many that even about 1% is a lot.
25. The thief is still logged in and can try again, change tricks or look at private data. Shutting them out
    ends the attack, freezing only stops one payment.
26. On new simulated banks, 222 of 25,316 honest visits reached 70, but only 44 reached 90. Alone, it should
    only act when it is very sure.
27. It never releases money, because nobody can undo that. It never lets the language model decide.
28. Only accounts that were really entered are paused. Your own address is not blocked either, if you used
    it on three different days.
29. It tells you the network, not the person. Thieves rent servers or use hijacked computers. The receiving
    account was opened by somebody whom the bank knows.
30. Many customers can share one address, so the provider needs the port and the exact second. The
    fingerprint shows whether anybody changed the file after the download.
31. Better: 58% of the takeovers in the login data instead of 41%. Worse: more honest logins disturbed (4.2%
    instead of 1.3%), and 56% of the held-out attacks instead of 62%.
32. A rule written down before the test protects you from picking the numbers you like. If you leave it, the
    reader must know, or the result looks stronger than it is.
33. Most of them tried only a few passwords and left, and the rule waits for 10 failures. A login log of a
    server also has no devices, and those attackers used names without a history. The 21 made 58% of all tries.
34. The desk sends headers with a made-up address, device and country, and the bank believes them only while
    `SIMULATION_MODE=1`. A real bank reads the address from the connection itself, or from its own proxy.
35. A script that gets into the page can read `localStorage`, even days later. A variable is gone when the
    page is closed. The price: reloading the page signs you out.
36. With the score, a thief could try amounts until the score is low enough.
37. No. It is the customer's own phone, address and password, so nothing is unusual yet. This is why
    BankGuard also judges every payment, and not only the login.
38. The customer already proved who they are. The bank only sees a valid token, which was made after the
    password and the code were checked.
39. A phone that leaves the Wi-Fi gets a new address, and that is normal. Our test bank has such customers. A
    new device and a new address together, without a login, almost never happen to an honest person.
40. The forest grows many trees independently and takes a vote. Boosting grows one tree after the other, and
    each new tree works on the mistakes of the trees before it.
41. Both learned from the same examples, so they often make the same mistake. Counted twice, that mistake
    would look very certain.
42. Without place and device, F1 falls from 0.92 to 0.51, and without the payments to 0.84. The other two
    groups change almost nothing on known attacks. But without the group about failed logins, recall on the
    three new attacks falls from 61% to 47%.
43. Validating refuses what does not have the allowed form, for example an amount below zero (422). Sanitizing
    makes strange text harmless and keeps it: a line break in the name of a login try becomes `?`, because that
    try is evidence.
44. Cleaning can miss something. With a parameter, the database never reads input as a command, whatever is in it.
45. DoS comes from one computer, DDoS from many at the same time. Each of the many can stay below the limit, so the
    bank also needs a limit for all strangers together.
46. First whoever is signed in, and addresses from which a customer signed in on three different days. New customers
    and customers on a journey have to share the rest with the attackers.
47. A password check is slow on purpose (about 0.3 seconds), so that stolen hashes are hard to crack. An attacker
    could use exactly that to keep the bank busy.
48. One that is bigger than the internet line. The line is full before the bank sees a request. The internet
    provider or a filtering service has to stop it earlier.
