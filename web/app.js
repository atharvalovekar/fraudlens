import { createAnalyzer } from "./fraudlens.js";

const $ = (id) => document.getElementById(id);
const V = "?v=__BUILD__";

// Four real reported scams from the test split of the public dataset (the dataset authors replaced links,
// numbers and dates with tags). The stock tip is a written example. The bank alert is in HDFC's real
// format, from an open-source SMS parser's tests.
const SAMPLES = [
  ["Bank KYC", "Dear Customer your SBI YONO NETBANKING Account blocked. <DATE_TIME> update your PAN card KYC immediately click the link <URL>"],
  ["Electricity bill", "Dear Customer your electricity power will be disconnect <DATE_TIME> your bill is not update please contact electricity office number <PHONE_NUMBER> thank you"],
  ["Reward points", "Your AXIS Credit Card Rewards Points Worth Rs.8665 will expire <DATE_TIME> Kindly Redeem your points in Your Account Click here <URL>"],
  ["Part-time job", "Part-time, <DATE_TIME> salary of 3,000 rupees no time limit, no fees please contact customerservice. Please add Whats-App: <URL>"],
  ["Stock tip (example)", "Guaranteed 5% return every week. Join our VIP Telegram group t.me/alphaprofits and pay the joining fee to rahul.k99@ybl. Only 10 seats left"],
  ["Real bank alert", "Sent Rs.250.00\nFrom HDFC Bank A/C *1234\nTo SHARMA TEA STALL\nOn 08/12/26\nRef 634212345601\nNot You?\nCall 18002586161/SMS BLOCK UPI to 7308080808"],
];

const STAMP = { high: "Looks like a scam", medium: "Be careful", low: "No strong warning signs" };
const SUMMARY = {
  high: "This message uses tricks that are common in reported scams. Do not act on it.",
  medium: "Some warning signs. Check with the sender through its official app or website before you do anything.",
  low: "Nothing here matches the usual scam tricks. That is not a guarantee, so still be careful with links and payment requests.",
};
const pct = (x) => `${(100 * x).toFixed(x < 0.01 ? 2 : 1).replace(/\.0$/, "")}%`;
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

let analyzer;

function marked(text, reasons) {
  // Find each reason's evidence in the text and mark it with the reason's number.
  const spans = [];
  reasons.forEach((r, i) => {
    if (!r.evidence) return;
    const at = text.toLowerCase().indexOf(r.evidence.toLowerCase());
    let b = at + r.evidence.length;
    const open = text.lastIndexOf("<", b - 1);
    if (at >= 0 && open >= at && text.indexOf(">", open) >= b) b = text.indexOf(">", open) + 1; // don't cut a <URL> tag in half
    if (at >= 0 && !spans.some((s) => at < s.b && b > s.a)) spans.push({ a: at, b, n: i + 1 });
  });
  spans.sort((x, y) => x.a - y.a);
  let out = "", pos = 0;
  for (const s of spans) {
    out += esc(text.slice(pos, s.a)) + `<mark data-n="${s.n}">${esc(text.slice(s.a, s.b))}<sup>${s.n}</sup></mark>`;
    pos = s.b;
  }
  out += esc(text.slice(pos));
  return out.replace(/&lt;(URL|PHONE_NUMBER|DATE_TIME|EMAIL_ADDRESS)&gt;/g, (_, t) =>
    `<span class="tag">${{ URL: "link", PHONE_NUMBER: "phone number", DATE_TIME: "date", EMAIL_ADDRESS: "email" }[t]}</span>`);
}

function show(v, text) {
  $("empty").hidden = true; $("result").hidden = false;
  const out = $("out"); out.dataset.level = v.level;
  $("score").textContent = v.score;
  $("meter").setAttribute("aria-label", `Risk score ${v.score} out of 100`);
  const arc = $("arc"), len = arc.getTotalLength ? arc.getTotalLength() : 157;
  arc.style.strokeDasharray = len; arc.style.strokeDashoffset = len * (1 - v.score / 100);
  $("stamp").textContent = STAMP[v.level];
  $("summary").textContent = SUMMARY[v.level];
  $("marked").innerHTML = marked(text, v.reasons);
  $("reasons").innerHTML = v.reasons.map((r) => `<li><span>${esc(r.text)}</span></li>`).join("");
  $("reasons").hidden = !v.reasons.length;
  $("reassure").innerHTML = v.reassurances.map((r) => `<li>${esc(r)}</li>`).join("");
  $("reassure").hidden = !v.reassurances.length;
  $("steps").innerHTML = v.next_steps.map((s) => `<li>${esc(s)
    .replace("Sanchar Saathi (Chakshu)", '<a href="https://sancharsaathi.gov.in">Sanchar Saathi (Chakshu)</a>')
    .replace("cybercrime.gov.in", '<a href="https://cybercrime.gov.in">cybercrime.gov.in</a>')}</li>`).join("");
  $("modelline").textContent = v.model_probability === null ? "" :
    `The text model alone rates this ${Math.round(100 * v.model_probability)}% likely to be a scam; the score above also weighs the rules.`;
  if (matchMedia("(max-width: 900px)").matches) out.scrollIntoView({ behavior: "smooth", block: "start" });
}

function run() {
  const text = $("text").value.trim();
  if (!text || !analyzer) return;
  show(analyzer.analyze(text, $("name").value.trim() || null), text);
}

function fillStats(m) {
  const t = m.test, c = t.combined, a = m.indian_bank_alerts;
  const vals = {
    test_total: (m.data.test.scam + m.data.test.legit).toLocaleString("en-IN"),
    test_scam: m.data.test.scam.toLocaleString("en-IN"), test_legit: m.data.test.legit.toLocaleString("en-IN"),
    recall: pct(c.recall), india: pct(c.india_recall), fpr: pct(c.false_positive_rate), alerts: `${a.flagged_leave_one_project_out} of ${a.messages}`,
  };
  document.querySelectorAll("[data-m]").forEach((el) => (el.textContent = vals[el.dataset.m]));
  const v1 = m.v1_baseline_on_same_test?.v1_combined;
  const rows = [
    ["Rules only", t.rules_only], ["Text model only", t.model_only], ["FraudLens (rules + model)", c],
  ].map(([n, x]) => `<tr${x === c ? ' class="us"' : ""}><th>${n}</th><td>${pct(x.recall)}</td><td>${pct(x.false_positive_rate)}</td></tr>`);
  if (v1) rows.push(`<tr class="old"><th>Version 1, before this data</th><td>${pct(v1.recall)}</td><td>${pct(v1.false_positive_rate)}</td></tr>`);
  $("cmp").innerHTML = rows.join("");
}

async function boot() {
  $("chips").innerHTML = SAMPLES.map(([n], i) => `<button type="button" data-i="${i}">${n}</button>`).join("");
  $("chips").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    $("text").value = SAMPLES[b.dataset.i][1]; run();
  });
  $("f").addEventListener("submit", (e) => { e.preventDefault(); run(); });
  $("clear").addEventListener("click", () => { $("text").value = ""; $("name").value = ""; $("result").hidden = true; $("empty").hidden = false; delete $("out").dataset.level; $("text").focus(); });
  const [config, metrics] = await Promise.all([fetch("data/config.json" + V).then((r) => r.json()), fetch("data/metrics.json" + V).then((r) => r.json())]);
  fillStats(metrics);
  try {
    const model = await fetch("data/model.json" + V).then((r) => r.json());
    analyzer = createAnalyzer(config, model);
    $("go").textContent = "Check it";
  } catch {
    analyzer = createAnalyzer(config, null);
    $("go").textContent = "Check it (rules only)";
  }
  $("go").disabled = false;
}
boot();
