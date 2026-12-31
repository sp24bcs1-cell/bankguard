// The bank's website. It only talks to the bank's own API, like any customer's browser would.
"use strict";

const $ = (id) => document.getElementById(id);
const visitor = { headers: {} };  // desk.js can add who the visitor pretends to be (simulation mode only)

// The login lives in this variable only. Saved in localStorage, any script on the page could steal it later.
let token = null, me = null, challenge = null, watching = null;

const STATUS = { completed: ["Sent", "good"], otp_required: ["Code needed", "warn"], frozen: ["On hold", "warn"],
                 rejected: ["Stopped by the bank", "bad"], failed: ["Not sent", "bad"], processing: ["Sending", ""] };

async function api(method, path, body) {
  const headers = { ...visitor.headers };
  if (body) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = "Bearer " + token;
  try {
    const answer = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
    return { code: answer.status, data: await answer.json() };
  } catch {
    return { code: 0, data: { detail: "The bank does not answer. Is the black BankGuard window still open?" } };
  }
}

const rupees = (paisa) => "Rs " + (paisa / 100).toLocaleString("en-US", { maximumFractionDigits: 2 });
const problem = (data) => typeof data.detail === "string" ? data.detail : "Please check what you typed.";

// Tell the attacker's desk what happened, so that it can keep count.
const tell = (action, detail) => document.dispatchEvent(new CustomEvent("bank", { detail: { action, ...detail } }));

function show(id) {
  for (const part of ["sign-in", "code-form", "account"]) $(part).hidden = part !== id;
  $("account-bar").hidden = id !== "account";
}

function notice(text, kind = "") {
  $("notice").textContent = text;
  $("notice").className = kind;
  $("notice").hidden = !text;
}

// --- signing in ----------------------------------------------------------------------------
$("sign-in").addEventListener("submit", async (event) => {
  event.preventDefault();
  const username = $("username").value.trim(), password = $("password").value;
  const start = performance.now();
  const { code, data } = await api("POST", "/login", { username, password });
  const seconds = (performance.now() - start) / 1000;
  if (code === 200) await enter(data.access_token);
  else if (code === 202) askForCode({ id: data.challenge_id, path: "/login/otp" });
  else notice(problem(data), "bad");
  tell("login", { username, password, code, seconds });
});

function askForCode(next) {
  challenge = next;
  notice("");
  $("code-text").textContent = next.path === "/login/otp"
    ? "Something about this login is unusual. We sent a code to the phone of the account's owner."
    : "This payment is unusual. We sent a code to the phone of the account's owner.";
  $("code").value = "";
  show("code-form");
  $("code").focus();
}

$("code-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const payment = challenge.path === "/transfers/otp";
  const { code, data } = await api("POST", challenge.path, { challenge_id: challenge.id, code: $("code").value });
  tell("code", { code });
  if (code !== 200) return notice(problem(data), "bad");
  if (!payment) return enter(data.access_token);
  show("account");
  notice("Your payment was sent.", "good");
  refresh();
});

$("code-back").addEventListener("click", () => { notice(""); show(token ? "account" : "sign-in"); refresh(); });

async function enter(newToken) {
  token = newToken;
  const { code, data } = await api("GET", "/me");
  if (code !== 200 || data.role !== "customer") return leave("This page is for customers only.");
  me = data;
  notice("");
  $("who").textContent = me.username;
  show("account");
  await refresh();
  // The bank can end a login at any moment. A real customer would also be told at once.
  clearInterval(watching);
  watching = setInterval(refresh, 2000);
}

function leave(text = "", kind = "") {
  clearInterval(watching);
  token = me = challenge = null;
  for (const field of ["password", "payee", "amount"]) $(field).value = "";
  show("sign-in");
  notice(text, kind);
}

$("sign-out").addEventListener("click", async () => { await api("POST", "/logout"); leave("You are signed out."); tell("logout", {}); });

// --- the account ---------------------------------------------------------------------------
async function refresh() {
  if (!token) return;
  const asked = token;
  const [account, list] = [await api("GET", "/me"), await api("GET", "/transfers")];
  if (asked !== token) return;  // signed out, or in as somebody else, while waiting for the answer
  if (account.code === 401 || list.code === 401) {
    leave("The bank ended this login. Please call the bank.", "bad");
    return tell("thrown out", {});
  }
  if (account.code !== 200 || list.code !== 200) return;
  $("balance").textContent = rupees(account.data.balance_paisa);
  $("payments").replaceChildren(...list.data.slice(0, 8).map(row));
  $("payees").replaceChildren(...[...new Set(list.data.filter((t) => t.status === "completed").map((t) => t.payee))]
    .map((name) => Object.assign(document.createElement("option"), { value: name })));
}

// Text goes in with textContent, never as HTML: names are chosen by other people.
function row(payment) {
  const [text, kind] = STATUS[payment.status] || [payment.status, ""];
  const line = document.createElement("tr");
  const when = new Date(payment.created_at + "Z").toLocaleString("en-GB",
    { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  for (const [value, style] of [[when, "when"], [payment.payee, ""], [rupees(payment.amount_paisa), "right"]])
    line.append(Object.assign(document.createElement("td"), { textContent: value, className: style }));
  const last = Object.assign(document.createElement("td"), { className: "right" });
  last.append(Object.assign(document.createElement("span"), { textContent: text, className: "tag " + kind }));
  line.append(last);
  return line;
}

$("pay").addEventListener("submit", async (event) => {
  event.preventDefault();
  const payee = $("payee").value.trim(), amount = Number($("amount").value.replaceAll(",", ""));
  if (!(amount > 0)) return notice("Please type an amount in rupees, for example 5000.", "bad");
  const paisa = Math.round(amount * 100);
  const { code, data } = await api("POST", "/transfers", { payee, amount_paisa: paisa });
  tell("payment", { payee, amount: rupees(paisa), code, status: data.status });
  if (data.status === "otp_required") return askForCode({ id: data.challenge_id, path: "/transfers/otp" });
  if (data.status === "completed") notice(`${rupees(paisa)} sent to ${payee}.`, "good");
  else if (data.status === "frozen")
    notice(`Your payment of ${rupees(paisa)} is on hold. Our security team is checking it. No money has left the account.`, "warn");
  else if (code !== 401) return notice(problem(data), "bad");
  $("payee").value = $("amount").value = "";
  refresh();
});
