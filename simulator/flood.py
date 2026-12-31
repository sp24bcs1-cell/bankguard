"""Floods your own bank with login tries and measures whether real customers still get in.

    python -m simulator.flood               200 computers at the same time (a distributed attack, DDoS)
    python -m simulator.flood --computers 1 one computer

It only works on this project's bank on this computer: the address is fixed on purpose, the "computers" are
made-up addresses that the bank only believes in the demo, and it stops by itself after a few seconds.
The Live demo page of the dashboard uses the same function.
"""
import argparse
import threading
import time
from collections import Counter
from dataclasses import dataclass, field

import numpy as np
import requests

from .live_attack import API, load_customers

SECONDS = 12
AT_ONCE = 30        # requests at the same time
CUSTOMERS = 4       # real customers who want to sign in while the flood is running
GIVE_UP = 20        # seconds a customer waits


@dataclass
class Flood:
    computers: int
    answers: Counter = field(default_factory=Counter)   # HTTP status: how often
    waits: list = field(default_factory=list)           # (status, seconds) of the real customers
    seconds: float = 0
    done: bool = False

    @property
    def sent(self) -> int:
        return sum(self.answers.values())

    @property
    def refused(self) -> int:
        return self.answers[429] + self.answers[503]


def address(i: int) -> str:
    return f"198.51.100.{i + 1}" if i < 250 else f"198.18.{i // 250}.{i % 250 + 1}"  # both reserved for tests


def attack(flood: Flood, stop: threading.Event, lock: threading.Lock, seed: int):
    rng, line = np.random.default_rng(seed), requests.Session()
    while not stop.is_set():
        who = {"x-client-ip": address(int(rng.integers(flood.computers))), "x-device": "botnet"}
        try:
            wrong = {"username": f"bot{rng.integers(10**6)}", "password": "x"}  # nosec B105 (a deliberately wrong password)
            status = line.post(f"{API}/login", json=wrong, headers=who, timeout=60).status_code
        except requests.RequestException:
            status = 0
        with lock:
            flood.answers[status] += 1


def sign_in(flood: Flood, customer):
    home = {"x-client-ip": customer.home_ip, "x-device": customer.devices[0], "x-country": customer.country}
    start = time.perf_counter()
    try:
        status = requests.post(f"{API}/login", json={"username": customer.username, "password": customer.password},
                               headers=home, timeout=GIVE_UP).status_code
    except requests.RequestException:
        status = 0
    flood.waits.append((status, time.perf_counter() - start))


def run(computers: int = 200, seconds: float = SECONDS, rng=None):
    """Yields the same Flood object about twice a second, and a last time when everything has ended."""
    rng = rng or np.random.default_rng()
    everybody = [c for c in load_customers().values() if c.past_payments >= 8]
    customers = [everybody[i] for i in rng.choice(len(everybody), CUSTOMERS, replace=False)]
    flood, stop, lock, start = Flood(computers), threading.Event(), threading.Lock(), time.perf_counter()
    threads = [threading.Thread(target=attack, args=(flood, stop, lock, int(rng.integers(2**31))), daemon=True)
               for _ in range(AT_ONCE)]
    for t in threads:
        t.start()
    try:
        while flood.seconds < seconds:
            time.sleep(0.5)
            flood.seconds = time.perf_counter() - start
            # The customers come one after the other, once the flood is running.
            if customers and flood.seconds > seconds / 4 * (1 + (CUSTOMERS - len(customers)) / 2):
                threads.append(threading.Thread(target=sign_in, args=(flood, customers.pop()), daemon=True))
                threads[-1].start()
            yield flood
    finally:
        stop.set()  # also when the person closes the page in the middle
    for t in threads:
        t.join(timeout=GIVE_UP)
    flood.done = True
    yield flood


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--computers", type=int, default=200, choices=range(1, 5001), metavar="1-5000")
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()
    for flood in run(args.computers, rng=np.random.default_rng(args.seed)):
        pass
    print(f"{flood.sent:,} requests from {flood.computers} computers in {flood.seconds:.0f} seconds")
    print(f"  refused by the shield: {flood.refused:,}   answered: {flood.sent - flood.refused:,}   {dict(flood.answers)}")
    print("Real customers who signed in from home at the same time:")
    for status, wait in flood.waits:
        print(f"  {'let in' if status == 200 else f'answer {status}' if status else 'gave up'} after {wait:.2f} seconds")


if __name__ == "__main__":
    main()
