"""Attacks your own running API and prints what happened: python -m simulator.security_check

Start the API first. The address is fixed to this computer on purpose.
"""
import secrets
import time
from statistics import median

import requests

API = "http://127.0.0.1:8000"
results = []


def check(name: str, ok: bool, detail: str):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}\n      {detail}")


def post(path, body, **headers):
    return requests.post(API + path, json=body, headers=headers, timeout=30)


def random_ip():
    return "10." + ".".join(str(secrets.randbelow(254) + 1) for _ in range(3))


def main():
    name, password = "check_" + secrets.token_hex(4), secrets.token_urlsafe(16)
    home = {"x-client-ip": random_ip(), "x-device": "windows-check", "x-country": "PK"}
    post("/register", {"username": name, "password": password}, **home)
    token = post("/login", {"username": name, "password": password}, **home).json()["access_token"]

    codes = [post("/login", {"username": s, "password": s}, **{"x-client-ip": random_ip()}).status_code
             for s in (f"{name}' OR '1'='1", f"{name}'--", "' UNION SELECT 1,2,3--", "'; DROP TABLE users;--")]
    alive = requests.get(API + "/me", headers={"Authorization": f"Bearer {token}"}, timeout=30).status_code
    check("SQL injection in the login", codes == [401] * 4 and alive == 200,
          f"4 injections answered {codes}, the users table still works ({alive})")

    paths = [("GET", "/me"), ("POST", "/transfers"), ("POST", "/transfers/otp"), ("GET", "/alerts"),
             ("POST", "/alerts/1/report"), ("POST", "/alerts/1/decision")]
    codes = [requests.request(m, API + p, timeout=30).status_code for m, p in paths]
    check("Requests without a login", set(codes) <= {401, 403}, f"{len(paths)} protected addresses answered {codes}")

    code = requests.get(API + "/alerts", headers={"Authorization": f"Bearer {token}"}, timeout=30).status_code
    check("Customer opens the analyst's alerts", code == 403, f"answered {code}")

    head, body, sig = token.split(".")
    codes = [requests.get(API + "/me", headers={"Authorization": f"Bearer {t}"}, timeout=30).status_code
             for t in (f"{head}.{body}.{sig[::-1]}", f"eyJhbGciOiJub25lIn0.{body}.", "garbage")]
    check("Forged login tokens", codes == [401] * 3, f"changed signature, alg none and garbage answered {codes}")

    attacker = {"x-client-ip": random_ip()}
    codes = [post("/login", {"username": name, "password": f"guess-{i}"}, **attacker).status_code for i in range(15)]
    # 403: nobody is on duty, so BankGuard blocked the address by itself before the limit was reached.
    check("Brute force", codes.count(401) <= 10 and set(codes[10:]) <= {403, 429} and 200 not in codes,
          f"{codes.count(401)} guesses were checked, {codes.count(429)} were refused by the limit (429)"
          f" and {codes.count(403)} because BankGuard had blocked the address (403)")

    def seconds(user):
        out = []
        for _ in range(8):
            start = time.perf_counter()
            post("/login", {"username": user, "password": "wrong"}, **{"x-client-ip": random_ip()})  # nosec B105 (a deliberately wrong password)
            out.append(time.perf_counter() - start)
        return median(out)
    real, ghost = seconds(name), seconds("nobody_" + secrets.token_hex(3))
    check("Guessing usernames from the response time", abs(real - ghost) < 0.05,
          f"existing user {real * 1000:.0f} ms, unknown user {ghost * 1000:.0f} ms (median of 8)")

    r = post("/register", {"username": name, "password": "my-secret"}, **home)  # nosec B105 (a deliberately bad password)
    check("Error message repeats the password", r.status_code == 422 and "my-secret" not in r.text, r.text[:120])

    r = post("/transfers", {"payee": name, "amount_paisa": -100000}, Authorization=f"Bearer {token}", **home)
    check("Negative transfer", r.status_code == 422, f"answered {r.status_code}")

    codes = [post("/register", {"username": "x" + secrets.token_hex(4), "password": password} | extra, **home).status_code
             for extra in ({"role": "analyst"}, {"username": "two\nlines"}, {"username": "in\u200bvisible"})]
    check("Input that does not belong there", codes == [422] * 3,
          f"an extra field, a line break and an invisible letter answered {codes}")

    codes = [requests.post(API + "/login", data=b"x" * size, headers={"x-client-ip": random_ip()}, timeout=30).status_code
             for size in (9_000, 1_000_000)]
    check("Requests that are far too large", codes == [413] * 2, f"9 KB and 1 MB answered {codes}")

    attacker = {"x-client-ip": random_ip()}
    codes = [post("/login/otp", {"challenge_id": "x" * 22, "code": f"{i:06}"}, **attacker).status_code for i in range(25)]
    check("Guessing one-time codes", codes[-1] == 429, f"{len(codes) - codes.count(429)} guesses were checked, then "
          f"{codes.count(429)} were refused with 429")

    attacker, line = {"x-client-ip": random_ip()}, requests.Session()
    codes = [line.get(API + "/", headers=attacker, timeout=30).status_code for _ in range(130)]
    check("One computer sends too many requests", codes[0] == 200 and codes[-1] == 429,
          f"{codes.count(200)} were answered, then {codes.count(429)} were refused with 429")

    print(f"\n{sum(results)} of {len(results)} checks passed")
    print("For a flood from 200 computers, run: python -m simulator.flood")


if __name__ == "__main__":
    main()
