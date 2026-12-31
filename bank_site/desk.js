// The attacker's desk (simulator/desk.py). Without simulation mode /desk does not exist and this stays empty.
"use strict";

(async () => {
  const desk = $("desk");
  const start = await fetch("/desk");
  if (!start.ok) return;
  const scenes = await start.json();
  let scene = null, next = 0, tries = [], busy = false, flooding = false;

  // --- small helpers. Text always goes in as text, never as HTML ---
  const make = (tag, text = "", kind = "") => Object.assign(document.createElement(tag), { textContent: text, className: kind });
  const box = (title, ...parts) => { const b = make("section"); b.append(make("h3", title), ...parts); return b; };
  const button = (text, kind, action) => { const b = make("button", text, kind); b.type = "button"; b.onclick = action; return b; };

  function choice(name, options, chosen, change) {
    const label = make("label", name), list = make("select");
    options.forEach((o, i) => { const line = make("option", o.label); line.value = i; line.selected = i === chosen; list.append(line); });
    list.onchange = () => change(Number(list.value));
    label.append(list);
    return label;
  }

  // --- the parts of the desk that never change ---
  const picker = make("div", "", "scenes"), body = make("div", "", "scene");
  picker.append(...scenes.map((s, i) => { const b = button(`${i + 1}. ${s.title}`, "", () => open(s.kind)); b.dataset.kind = s.kind; return b; }));
  desk.append(make("h2", "The attacker's desk"), make("p", "Not part of the bank. Who do you want to be?", "dim"), picker, body);
  desk.hidden = false;
  document.body.classList.add("with-desk");

  // --- the flood: this page plays 200 computers at once. It can only reach the bank that it came from ---
  const counts = make("div", "", "counts");

  function showCounts(f) {
    const line = (what, number, kind = "") => { const l = make("p", what); l.append(make("b", number.toLocaleString("en-US"), kind)); return l; };
    counts.replaceChildren(line("Requests sent", f.sent), line("Refused by the shield", f.refused, "good"), line("Answered", f.sent - f.refused));
  }

  async function flood() {
    if (flooding) return;
    flooding = true;
    const f = { sent: 0, refused: 0 }, end = Date.now() + scene.flood.seconds * 1000, bots = scene.flood.bots;
    const bot = async () => {
      while (Date.now() < end) {
        const from = `198.51.100.${1 + Math.floor(Math.random() * bots)}`;
        try {
          const answer = await fetch("/", { cache: "no-store", headers: { "x-client-ip": from, "x-device": "botnet" } });
          await answer.text();
          if (answer.status === 429 || answer.status === 503) f.refused += 1;
        } catch { f.refused += 1; }  // the bank did not even open the connection
        f.sent += 1;
      }
    };
    const clock = setInterval(() => showCounts(f), 200);
    draw();
    await Promise.all([1, 2, 3, 4, 5].map(bot));  // a browser opens 6 connections, and one stays free for the customer
    clearInterval(clock);
    showCounts(f);
    flooding = false;
    if (scene.flood) draw();
  }

  async function open(kind) {
    if (busy || flooding) return;
    busy = true;
    const answer = await fetch(`/desk/${kind}?avoid=${encodeURIComponent(scene?.victim || "")}`);
    const data = await answer.json();
    busy = false;
    if (!answer.ok) return body.replaceChildren(make("p", data.detail, "warn"));
    scene = data; next = 0; tries = []; counts.replaceChildren();
    for (const b of picker.children) b.classList.toggle("on", b.dataset.kind === kind);
    leave();
    let copied = null;
    if (scene.home_login) {  // the real customer, at home, a moment before the thief
      pretend(0, 0);
      copied = (await api("POST", "/login", scene.home_login)).data.access_token;
    }
    pretend(scene.place, scene.device);
    if (scene.kind === "session_hijacking") {  // the thief has the open login itself
      if (copied) await enter(copied);
      else notice("The bank asked the real customer for a code, so there is no open login to copy. Press Start again.", "warn");
    }
    fill();
    draw();
  }

  function pretend(place, device) {
    [scene.place_now, scene.device_now] = [place, device];
    const p = scene.places[place], d = scene.devices[device];
    visitor.headers = { "x-client-ip": p.ip, "x-country": p.country, "x-device": d.device };
  }

  function fill() {
    const login = scene.logins[next];
    if (login) [$("username").value, $("password").value] = [login.username, login.password];
    if (!$("sign-in").hidden) document.querySelector("#sign-in button").focus({ preventScroll: true });
  }

  function draw() {
    const steps = make("ol");
    steps.append(...scene.steps.map((s) => make("li", s)));
    const who = scene.places[scene.place_now];
    const parts = [make("p", scene.story, "story"), box("Do this", steps)];

    if (scene.logins.length > 1) {
      const list = make("div", "", "stolen");
      list.append(...scene.logins.map((login, i) => {
        const line = button("", i === next ? "now" : "", () => { next = i; fill(); draw(); });
        line.append(make("span", login.username), make("code", login.password), make("em", login.result || "", login.kind || ""));
        return line;
      }));
      parts.push(box(scene.kind === "brute_force" ? "Your guesses" : "Your stolen list", list));
    }
    if (scene.flood) {
      const go = button(flooding ? "The flood is running" : "Start the flood", "do", flood);
      go.disabled = flooding;
      parts.push(go, counts);
    }
    if (scene.payment && (scene.kind !== "impossible_travel" || !$("account").hidden)) {
      const pay = button(`Fill in the payment: Rs ${scene.payment.amount.toLocaleString("en-US")} to ${scene.payment.payee}`, "do", () => {
        [$("payee").value, $("amount").value] = [scene.payment.payee, scene.payment.amount];
      });
      pay.disabled = $("account").hidden;
      parts.push(pay);
    }
    if (tries.length && scene.logins.length <= 1) {  // a list already shows its answers
      const log = make("ul", "", "log");
      log.append(...tries.slice(-5).reverse().map((t) => { const l = make("li", t.what); l.append(make("em", t.answer, t.kind)); return l; }));
      parts.push(box("The bank's answers", log));
    }
    parts.push(make("p", scene.watch, "watch"));
    const more = make("details", "", "sees");
    more.open = scene.more_open;
    more.ontoggle = () => { scene.more_open = more.open; };
    more.append(make("summary", `The bank sees: ${who.label.toLowerCase().startsWith("customer") ? "the customer's home" : who.label}, ${
        scene.devices[scene.device_now].label.startsWith("The customer") ? "a known phone" : "an unknown computer"}`),
      choice("Where you are", scene.places, scene.place_now, (i) => { pretend(i, scene.device_now); draw(); }),
      choice("Your device", scene.devices, scene.device_now, (i) => { pretend(scene.place_now, i); draw(); }),
      make("p", `Address ${who.ip}. Change these to try your own ideas.`, "dim"));
    parts.push(more);
    parts.push(button("Start again with somebody else", "quiet", () => open(scene.kind)));
    const list = body.querySelector(".stolen"), scrolled = list ? list.scrollTop : 0;
    body.replaceChildren(...parts);
    const now = body.querySelector(".stolen .now");
    if (now) {
      const box = now.parentElement;
      box.scrollTop = Math.max(scrolled, now.offsetTop - box.offsetTop - box.clientHeight + now.offsetHeight);
    }
  }

  const slow = (seconds) => seconds < 10 ? seconds.toFixed(1) : Math.round(seconds);
  const LOGIN = { 200: ["You are in", "good"], 202: ["Code needed", "warn"], 401: ["Wrong", ""], 403: ["You are blocked", "bad"],
                  429: ["Too many tries", "bad"], 503: ["Bank too busy", "bad"] };
  const PAYMENT = { completed: ["Sent", "good"], otp_required: ["Code needed", "warn"], frozen: ["On hold", "bad"] };

  document.addEventListener("bank", ({ detail: d }) => {
    if (!scene) return;
    if (d.action === "login") {
      let [answer, kind] = LOGIN[d.code] || ["No answer", "bad"];
      if (scene.flood) answer += ` after ${slow(d.seconds)} s`;
      tries.push({ what: `${tries.length + 1}. Login as ${d.username}`, answer, kind });
      const login = scene.logins[next];
      if (login && login.username === d.username && login.password === d.password) {
        [login.result, login.kind] = [answer, kind];
        if (d.code === 401 && next < scene.logins.length - 1) { next += 1; fill(); }
      }
    } else if (d.action === "payment") {
      const refused = d.code === 401 ? "Thrown out" : d.code === 423 ? "Payments paused" : d.code === 403 ? "You are blocked" : "Refused";
      const [answer, kind] = PAYMENT[d.status] || [refused, "bad"];
      tries.push({ what: `${tries.length + 1}. ${d.amount} to ${d.payee}`, answer, kind });
    } else if (d.action === "code") tries.push({ what: `${tries.length + 1}. Typed a code`, ...(d.code === 200 ? { answer: "Right", kind: "good" } : { answer: "Wrong", kind: "bad" }) });
    else if (d.action === "thrown out") { tries.push({ what: "The bank ended your login", answer: "Thrown out", kind: "bad" }); fill(); }
    else fill();
    draw();
  });

  open(scenes[0].kind);
})();
