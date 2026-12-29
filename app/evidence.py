"""The evidence file of one case, for the police or the bank's lawyers.

A ZIP with two files. report.pdf is for people: what happened, where it came from, where the money was
going and what the bank did. events.csv holds every single step with its exact time in UTC, because the
internet provider needs the second and the port number to find its customer (RFC 6302). The report prints
the SHA-256 fingerprint of events.csv. If anybody changes one letter of that file later, the fingerprint
no longer fits.

Unlike the AI report, this file holds real names and addresses: the authorities need them. So it is never
sent anywhere by the program. An analyst downloads it, and the download is logged.
"""
import csv
import hashlib
import io
import zipfile
from datetime import timedelta

from fpdf import FPDF
from sqlalchemy.orm import Session

from detection.geo import country_name
from detection.risk import band
from detection.rules import RULES
from . import config, guard, models, origin
from .report import STATUS_MEANING

STEPS = {"login_failed": "Login with a wrong password", "login_success": "Login with the right password",
         "login_confirmed": "Got into the account", "login_refused": "Login refused, address blocked",
         "transfer_requested": "Asked for a payment", "transfer_completed": "Payment sent",
         "transfer_refused": "Payment refused, account paused"}
SHOWN = 25  # rows of the timeline in the PDF, the CSV has all of them
PAKISTAN = timedelta(hours=5)  # no summer time


def safe(text) -> str:
    """The built-in PDF fonts only know Western letters. Attackers may type anything as a username."""
    return str(text).encode("latin-1", "replace").decode("latin-1")


def rupees(paisa: int) -> str:
    return f"Rs {paisa / 100:,.2f}"


def events_csv(events: list[models.Event]) -> bytes:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["event", "time_utc", "what", "username", "address", "port", "device", "country", "amount_rupees",
                "receiver", "risk"])
    for e in events:
        row = [e.id, e.timestamp.isoformat(timespec="milliseconds") + "Z", e.event_type, e.username, e.ip, e.port or "",
               e.device, e.country, "" if e.amount_paisa is None else f"{e.amount_paisa / 100:.2f}", e.payee,
               "" if e.risk is None else e.risk]
        # Excel runs cells that start with these signs as formulas, and an attacker chose some of the text.
        w.writerow([f"'{c}" if isinstance(c, str) and c[:1] in ("=", "+", "-", "@", "\t", "\r") else c for c in row])
    return out.getvalue().encode("utf-8")


class Page(FPDF):
    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", size=8)
        self.set_text_color(115)
        self.cell(0, 5, f"{self.title}, page {self.page_no()} of {{nb}}", align="C")

    def section(self, title: str):
        self.ln(3)
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(23)
        self.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT")

    def text_block(self, text: str):
        self.set_font("Helvetica", size=10)
        self.set_text_color(38)
        self.multi_cell(0, 5.2, safe(text), align="L", new_x="LMARGIN", new_y="NEXT")

    def facts(self, rows: list[tuple[str, str]]):
        self.set_font("Helvetica", size=10)
        self.set_draw_color(229)
        self.set_text_color(38)
        with self.table(col_widths=(32, 68), first_row_as_headings=False, borders_layout="HORIZONTAL_LINES",
                        text_align="LEFT", line_height=5.4, padding=1) as table:
            for name, value in rows:
                line = table.row()
                line.cell(safe(name))
                line.cell(safe(value))

    def rows(self, head: tuple, body: list[tuple], widths: tuple):
        self.set_font("Helvetica", size=8.5)
        self.set_draw_color(229)
        self.set_text_color(38)
        with self.table(col_widths=widths, borders_layout="HORIZONTAL_LINES", text_align="LEFT", line_height=4.6,
                        padding=.8) as table:
            for line in [head, *body]:
                row = table.row()
                for value in line:
                    row.cell(safe(value))


def both_times(t) -> str:
    return f"{t:%Y-%m-%d %H:%M:%S} UTC ({t + PAKISTAN:%d %b %Y, %H:%M:%S} in Pakistan)"


def write_pdf(alert: models.Alert, events, transfers, where: dict, fingerprint: str, analyst: str) -> bytes:
    now, net = models.utcnow(), where["network"]
    pdf = Page()
    pdf.set_title(f"BankGuard case {alert.id}")
    pdf.set_auto_page_break(True, 18)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, f"Evidence report, case {alert.id}", new_x="LMARGIN", new_y="NEXT")
    pdf.text_block(f"Made on {both_times(now)} by {analyst}, with BankGuard.")
    if config.SIMULATION_MODE:
        pdf.ln(2)
        pdf.set_fill_color(254, 242, 242)
        pdf.set_text_color(153, 27, 27)
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(0, 6, "PRACTICE CASE. The bank, the customers, the addresses and the attack are made up. "
                             "Do not send this file to any authority.", fill=True, align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_fill_color(255)  # or every table below would be red too

    pdf.section("What happened")
    result = {"open": "waiting for an analyst", "confirmed": f"confirmed as an attack by {alert.decided_by}",
              "false_alarm": f"marked as a false alarm by {alert.decided_by}"}[alert.status]
    pdf.facts([
        ("First step", both_times(where["first_seen"])), ("Last step", both_times(where["last_seen"])),
        ("Login tries", str(where["tries"])),
        ("Customer accounts touched", ", ".join(where["accounts"][:12]) + (
            f" and {len(where['accounts']) - 12} more" if len(where["accounts"]) > 12 else "") or "none"),
        ("Names tried that do not exist", str(where["unknown_names"])),
        ("Risk score", f"{alert.risk:.0f} out of 100 ({band(alert.risk)})"), ("Result", result)])

    pdf.section("Where it came from")
    owner = f"{net['owner']} (network AS{net['asn']})" if net["owner"] else net["note"] or "unknown"
    pdf.facts([
        ("Internet address", where["address"]),
        ("Port numbers", ", ".join(map(str, where["ports"][:15])) or "not recorded"),
        ("Network owner", owner + (", made up for this demo" if net["made_up"] else "")),
        ("Kind of connection", net["kind"] or "not known"), ("Country", country_name(net["country"])),
        ("Device", where["device"] or "not known"),
        ("Used by this customer before", "yes, so it may be the customer's own connection" if where["own_address"] else "no"),
        ("Other cases, same address", ", ".join(map(str, where["same_address"])) or "none"),
        ("Other cases, same device", ", ".join(map(str, where["same_device"])) or "none")])
    pdf.ln(1.5)
    pdf.text_block("An internet address shows which network was used, not who the person is. The visitor may have used "
                   "a rented server, a VPN or somebody else's computer. The network owner can look up its customer "
                   "with the address, the port number and the exact time in UTC from events.csv.")

    if transfers:
        pdf.section("Where the money was going")
        pdf.rows(("Payment", "To account", "Amount", "What happened to it"),
                 [(str(t.id), t.payee, rupees(t.amount_paisa), STATUS_MEANING[t.status]) for t in transfers],
                 (14, 24, 24, 38))
        for r in where["receivers"]:
            if r["other_cases"]:
                pdf.ln(1.5)
                pdf.text_block(f"The account {r['username']} also received or was meant to receive money in case "
                               f"{', '.join(map(str, r['other_cases'][:10]))}.")

    pdf.section("Why the bank noticed it")
    for r in alert.rules:
        pdf.text_block(f"- {RULES[r]['why']} (MITRE ATT&CK {RULES[r]['attack']})")
    if alert.ml_score is not None:
        pdf.text_block(f"- The learning models gave this visit {alert.ml_score:.2f} out of 1.")

    pdf.section("What the bank did")
    done = [f"- Put {rupees(sum(t.amount_paisa for t in transfers if t.status in ('frozen', 'rejected')))} on hold "
            "before any of it moved."] if any(t.status in ("frozen", "rejected") for t in transfers) else []
    if alert.shut_at:
        done.append(f"- {both_times(alert.shut_at)}: {alert.shut_by} ended the visitor's logins"
                    + (f", paused payments of {', '.join(alert.shut_steps['paused'])}" if alert.shut_steps.get("paused") else "")
                    + (f" and blocked {alert.shut_steps['blocked']} for 24 hours" if alert.shut_steps.get("blocked") else "") + ".")
    for line in done or ["- Nothing beyond logging it."]:
        pdf.text_block(line)

    pdf.section("Step by step")
    body = [(f"{e.timestamp:%Y-%m-%d %H:%M:%S}", STEPS.get(e.event_type, e.event_type), e.username,
             str(e.port or ""), f"{rupees(e.amount_paisa)} to {e.payee}" if e.amount_paisa else "") for e in events[:SHOWN]]
    pdf.rows(("Time (UTC)", "What", "Account", "Port", "Payment"), body, (21, 29, 16, 8, 26))
    if len(events) > SHOWN:
        pdf.text_block(f"The first {SHOWN} of {len(events)} steps. All of them are in events.csv.")

    pdf.section("Is the evidence unchanged?")
    pdf.text_block("SHA-256 fingerprint of events.csv:")
    pdf.set_font("Courier", size=9)
    pdf.cell(0, 6, fingerprint, new_x="LMARGIN", new_y="NEXT")
    pdf.text_block("To check it on Windows, open a Command Prompt in the folder and type: certutil -hashfile events.csv "
                   "SHA256. If the letters are the same, nobody changed the file.")

    pdf.section("Where to report")
    pdf.text_block("In Pakistan: National Cyber Crime Investigation Agency (NCCIA), helpline 1799. Keep the original "
                   "records at the bank. The police will ask for them.")
    return bytes(pdf.output())


def pack(db: Session, alert: models.Alert, transfers: list[models.Transfer], analyst: str) -> bytes:
    events = guard.session_events(db, alert)
    table = events_csv(events)
    pdf = write_pdf(alert, events, transfers, origin.trace(db, alert), hashlib.sha256(table).hexdigest(), analyst)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("report.pdf", pdf)
        z.writestr("events.csv", table)
    return out.getvalue()
