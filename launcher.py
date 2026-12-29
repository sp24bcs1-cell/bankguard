"""Starts everything with one double-click. BankGuard.bat calls this file.

python launcher.py          start the bank and the dashboard, then open both in the browser
python launcher.py server   start only the bank
python launcher.py reset    delete all cases and make a fresh month of demo history
python launcher.py update   get the newest version from GitHub
"""
import os
import secrets
import subprocess  # nosec B404 (only starts this project's own programs)
import sys
import time
import webbrowser
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).parent
BANK, DASHBOARD = "http://127.0.0.1:8000", "http://127.0.0.1:8501"
SERVE_BANK = ["uvicorn", "app.main:app", "--port", "8000", "--log-level", "warning"]
SERVE_DASHBOARD = ["streamlit", "run", "dashboard.py", "--server.port", "8501", "--server.headless", "true",
                   "--logger.level", "error"]


def python(*args) -> list[str]:
    return [sys.executable, "-m", *args]


def is_up(url: str) -> bool:
    try:
        with urlopen(url, timeout=1) as answer:  # nosec B310 (fixed address on this computer)
            return answer.status == 200
    except (URLError, OSError):
        return False


def bank_is_up() -> bool:
    return is_up(BANK + "/docs")


def dashboard_is_up() -> bool:
    return is_up(DASHBOARD + "/_stcore/health")


def run(*args):
    if subprocess.run(python(*args), cwd=ROOT).returncode:  # nosec B603 (fixed commands, no outside text)
        raise SystemExit("\nThat step did not work. The reason is in the lines above.")


# --- first start: make whatever is missing ------------------------------------------------
def install_packages():
    """A new version may need new packages. Only runs when requirements.txt changed since the last time."""
    wanted, done = (ROOT / "requirements.txt").read_text(encoding="utf-8"), Path(sys.prefix) / "bankguard-installed.txt"
    if not done.exists() or done.read_text(encoding="utf-8") != wanted:
        print("Installing the packages this version needs. This can take a few minutes the first time...", flush=True)
        run("pip", "install", "--quiet", "--disable-pip-version-check", "-r", "requirements.txt")
        done.write_text(wanted, encoding="utf-8")


def prepare():
    install_packages()
    env = ROOT / ".env"
    if not env.exists():
        env.write_text(f"SECRET_KEY={secrets.token_hex(32)}\nSIMULATION_MODE=1\n", encoding="utf-8")
        print("Made a new .env file with a secret key.")
    from detection import ml
    if ml.load(ROOT / ml.MODEL_PATH) is None:
        print("Training the models. This takes a few seconds...")
        run("ml.train")
    from app import models
    from app.database import SessionLocal, prepare_tables
    from sqlalchemy import func, select
    prepare_tables()  # also brings a database from an older version up to date
    with SessionLocal() as db:
        customers = db.scalar(select(func.count()).where(models.User.role == "customer"))
        analysts = db.scalar(select(func.count()).where(models.User.role == "analyst"))
        newest = db.scalar(select(func.max(models.Event.timestamp)))
    if not customers:
        run("simulator.seed_demo")
    elif newest and (models.utcnow() - newest).days >= 1:
        print("Tip: the demo history is more than a day old. Double-click \"Reset demo\" in the "
              "folder windows before you present.")
    if not analysts:
        print("\nNobody can sign in yet. Choose a username and password for the dashboard:")
        run("app.create_analyst")


def must_be_closed():
    if bank_is_up():
        raise SystemExit("BankGuard is running. Close its black window first, then try again.")


def update():
    must_be_closed()
    if subprocess.run(["git", "pull", "--ff-only"], cwd=ROOT).returncode:  # nosec B603 B607 (fixed command)
        raise SystemExit("\nThe update did not work. The reason is in the lines above. Nothing was changed.")
    install_packages()
    print("\nBankGuard is up to date. Double-click the BankGuard icon to start.")


def reset():
    must_be_closed()
    print("This deletes all cases, payments and demo customers, and makes a fresh month of history.\n"
          "Your own login, your .env file and your models stay.")
    if input("Type Y and press Enter to continue: ").strip().lower() != "y":
        raise SystemExit("Nothing was changed.")
    run("simulator.seed_demo", "--fresh")
    prepare()
    print("\nReady. Double-click the BankGuard icon to start.")


# --- running ------------------------------------------------------------------------------
def wait_until(ready, process, name: str, seconds: int = 90):
    end = time.time() + seconds
    while not ready():
        if process.poll() is not None or time.time() > end:
            raise SystemExit(f"{name} did not start. The reason is in the lines above.")
        time.sleep(0.3)


def open_browser():
    webbrowser.open(BANK)       # where the attacks happen
    webbrowser.open(DASHBOARD)  # opened last, so it is the tab you see first


def start(only_bank: bool):
    if bank_is_up() and (only_bank or dashboard_is_up()):
        print("BankGuard is already running.")
        if not only_bank:
            open_browser()
        return
    running = []
    try:
        if not bank_is_up():
            print("Starting the bank...")
            prepare()
            # This file only ever starts the demo, on this computer. Without simulation mode the one-time codes
            # would not be shown and nobody could sign in, so do not depend on the .env file for it.
            if os.getenv("SIMULATION_MODE") != "1":
                print("Note: .env has no line SIMULATION_MODE=1. The demo turns it on by itself.")
            demo = {**os.environ, "SIMULATION_MODE": "1"}
            running.append(subprocess.Popen(python(*SERVE_BANK), cwd=ROOT, env=demo))  # nosec B603 (fixed command)
            wait_until(bank_is_up, running[-1], "The bank")
        if not only_bank:
            print("Starting the dashboard...")
            running.append(subprocess.Popen(python(*SERVE_DASHBOARD), cwd=ROOT,  # nosec B603 (fixed command)
                                            stdout=subprocess.DEVNULL))
            wait_until(dashboard_is_up, running[-1], "The dashboard")
            open_browser()
        print("\nBankGuard is running.\n"
              f"The bank's website, for the attacker:   {BANK}\n"
              + ("" if only_bank else f"The dashboard, for the bank's analyst:  {DASHBOARD}\n") +
              "Keep this window open. Closing it stops everything.\n"
              "One-time codes appear below:\n", flush=True)
        while all(p.poll() is None for p in running):
            time.sleep(0.5)
        print("One part of BankGuard stopped, so the rest is stopping too.")
    except KeyboardInterrupt:
        print("Stopping...")
    finally:
        for p in running:
            p.terminate()


if __name__ == "__main__":
    task = sys.argv[1] if len(sys.argv) > 1 else ""
    {"reset": reset, "update": update}.get(task, lambda: start(only_bank=task == "server"))()
