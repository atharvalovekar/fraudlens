// FraudLens in the browser: the same rules, link and UPI checks and the same trained model as
// backend/fraudlens, exported by backend/scripts/export_web.py. test/parity.test.js checks that
// this file gives the same score as the Python code on every test message.

const W = "[\\p{L}\\p{N}_]"; // Python's Unicode \w
const B = `(?:(?<=${W})(?!${W})|(?<!${W})(?=${W}))`; // Python's Unicode \b

// Translate a Python regex (as used in this project) to a JavaScript one with the same meaning.
export function pyRegex(src, flags = "") {
  let out = "", inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\" && i + 1 < src.length) {
      const n = src[++i];
      if (n === "b" && !inClass) out += B;
      else if (n === "d") out += "\\p{Nd}";
      else if (n === "w") out += inClass ? "\\p{L}\\p{N}_" : W;
      else if ("'\" ".includes(n)) out += n;
      else out += "\\" + n;
      continue;
    }
    if (c === "[" && !inClass) inClass = true;
    else if (c === "]" && inClass) inClass = false;
    out += c;
  }
  return new RegExp(out, "u" + flags);
}

const cps = (s) => Array.from(s);
// Python's text[a:b] counts code points; JavaScript indexes UTF-16 units.
const cpIndex = (s, unitIdx) => cps(s.slice(0, unitIdx)).length;
const cpSlice = (arr, a, b) => arr.slice(Math.max(0, a), b).join("");

function roundHalfEven(x) {
  const f = Math.floor(x), d = x - f;
  if (d > 0.5) return f + 1;
  if (d < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

function levenshtein(a, b) {
  a = cps(a); b = cps(b);
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++)
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}

// rapidfuzz fuzz.token_sort_ratio: sort words, then normalised Indel similarity x 100.
export function tokenSortRatio(a, b) {
  const sort = (s) => s.split(/\s+/).filter(Boolean).sort().join(" ");
  const x = cps(sort(a)), y = cps(sort(b));
  if (!x.length && !y.length) return 100;
  const dp = Array(y.length + 1).fill(0);
  for (let i = 1; i <= x.length; i++) {
    let diag = 0;
    for (let j = 1; j <= y.length; j++) {
      const up = dp[j];
      dp[j] = x[i - 1] === y[j - 1] ? diag + 1 : Math.max(dp[j], dp[j - 1]);
      diag = up;
    }
  }
  return (2 * dp[y.length] / (x.length + y.length)) * 100;
}

class TextModel {
  constructor(m) {
    this.parts = m.parts.map((p) => ({ ...p, index: new Map(p.vocab.map((t, i) => [t, i])) }));
    this.coef = m.coef; this.intercept = m.intercept;
    const tok = /[\p{L}\p{N}_]{2,}/gu;
    this.wordGrams = (text, [lo, hi]) => {
      const t = text.toLowerCase().match(tok) || [], out = [];
      for (let n = lo; n <= hi; n++) for (let i = 0; i + n <= t.length; i++) out.push(t.slice(i, i + n).join(" "));
      return out;
    };
    this.charGrams = (text, [lo, hi]) => {
      const out = [];
      const words = text.toLowerCase().replace(/\s\s+/g, " ").split(/\s+/).filter(Boolean);
      for (const word of words) {
        const w = cps(" " + word + " ");
        for (let n = lo; n <= hi; n++) {
          let off = 0;
          out.push(w.slice(0, n).join(""));
          while (off + n < w.length) { off++; out.push(w.slice(off, off + n).join("")); }
          if (off === 0) break;
        }
      }
      return out;
    };
  }
  prob(text) {
    let z = this.intercept, offset = 0;
    for (const p of this.parts) {
      const grams = p.analyzer === "word" ? this.wordGrams(text, p.ngram_range) : this.charGrams(text, p.ngram_range);
      const counts = new Map();
      for (const g of grams) { const i = p.index.get(g); if (i !== undefined) counts.set(i, (counts.get(i) || 0) + 1); }
      let norm = 0; const vals = [];
      for (const [i, c] of counts) { const v = (1 + Math.log(c)) * p.idf[i]; vals.push([i, v]); norm += v * v; }
      norm = Math.sqrt(norm) || 1;
      for (const [i, v] of vals) z += this.coef[offset + i] * (v / norm);
      offset += p.vocab.length;
    }
    return 1 / (1 + Math.exp(-z));
  }
}

export function createAnalyzer(config, model) {
  const rules = config.rules.map((r) => ({
    ...r, res: r.patterns.map((p) => pyRegex(p, "gi")),
    unless: r.unless_before ? pyRegex(r.unless_before + "[^.!]{0,40}$", "i") : null,
  }));
  const negation = pyRegex(config.negation, "i");
  const investment = new Set(config.investment_rules);
  const payAsk = pyRegex(config.pay_ask, "i");
  const alert = { mask: pyRegex(config.alert.mask, "i"), verb: pyRegex(config.alert.verb, "i"), ask: pyRegex(config.alert.ask, "i") };
  const u = config.urls;
  const urlRe = pyRegex(u.url_re, "gi"), upiRe = pyRegex(config.upi_re, "gi"), regNoRe = pyRegex(config.reg_no_re, "g");
  const tm = model ? new TextModel(model) : null;
  const norm = config.normalise.map(([p, tag, f]) => [pyRegex(p, "g" + f), tag]);
  const normalise = (t) => { for (const [re, tag] of norm) t = t.replace(re, tag); return t.replace(/\s+/gu, " ").trim(); };
  const registry = config.registry;
  const byReg = new Map(registry.map((e) => [e.reg_no.toUpperCase(), e]));

  function matchRules(text) {
    const T = cps(text), hits = [];
    for (const r of rules) {
      for (const re of r.res) {
        re.lastIndex = 0; let m, found = null;
        while ((m = re.exec(text))) {
          const s = cpIndex(text, m.index);
          const negated = negation.test(cpSlice(T, s - 70, s));
          const unless = r.unless && r.unless.test(cpSlice(T, s - 60, s));
          if (!negated && !unless) { found = m; break; }
          if (m[0] === "") re.lastIndex++;
        }
        if (found) { hits.push({ kind: r.id, weight: r.weight, text: r.reason, evidence: cps(found[0]).slice(0, 80).join("") }); break; }
      }
    }
    return hits;
  }

  const host = (url) => {
    let s = url.startsWith("http") ? url : "http://" + url;
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
    s = s.split(/[/?#]/)[0];
    s = s.slice(s.lastIndexOf("@") + 1).replace(/:\d*$/, "").toLowerCase();
    return s.startsWith("www.") ? s.slice(4) : s;
  };
  const registrable = (h) => {
    const p = h.split(".");
    if (p.length >= 3 && ["co", "com", "net", "org"].includes(p[p.length - 2]) && p[p.length - 1] === "in") return p.slice(-3).join(".");
    return p.slice(-2).join(".");
  };
  function checkUrl(url) {
    const h = host(url), reg = registrable(h), flags = []; let weight = 0;
    if (u.brands.includes(reg)) return { host: h, flags: ["known_broker_domain"], weight: 0 };
    const label = reg.split(".")[0];
    for (const b of u.brands) {
      const bl = b.split(".")[0], d = levenshtein(label, bl);
      if ((d > 0 && d <= 2 && bl.length >= 5) || (label.includes(bl) && label !== bl)) { flags.push("lookalike_of:" + b); weight = Math.max(weight, 0.8); break; }
    }
    if (url.toLowerCase().split("?")[0].endsWith(".apk")) { flags.push("apk_download"); weight = Math.max(weight, 0.7); }
    if (u.shorteners.includes(reg)) { flags.push("link_shortener"); weight = Math.max(weight, 0.3); }
    if (u.risky_tlds.includes(reg.split(".").pop())) { flags.push("risky_tld"); weight = Math.max(weight, 0.3); }
    if (u.chat_hosts.includes(h)) { flags.push("chat_invite"); weight = Math.max(weight, 0.4); }
    return { host: h, flags, weight };
  }
  function findUrls(text) {
    const out = []; urlRe.lastIndex = 0; let m;
    while ((m = urlRe.exec(text))) {
      if (text.slice(Math.max(0, m.index - 1), m.index).includes("@")) continue;
      out.push(m[1].replace(/[.,)]+$/, ""));
    }
    return out;
  }
  function findUpi(text) {
    const out = []; upiRe.lastIndex = 0; let m;
    while ((m = upiRe.exec(text))) {
      const tail = cps(text.slice(m.index + m[0].length)).slice(0, 5).join("");
      if (tail.startsWith(".") && /\.[a-z]{2,}$/i.test(tail + "x")) continue;
      out.push(m[0].toLowerCase());
    }
    return out;
  }
  function lookupName(name) {
    let best = null;
    registry.forEach((e, i) => { const s = tokenSortRatio(name.toLowerCase(), e.name.toLowerCase()); if (!best || s > best.s) best = { s, e }; });
    if (best && best.s >= 88) return { match: best.e, note: `Closest registered name: ${best.e.name} (${best.e.reg_no}, ${best.e.category}).` };
    return { match: null, note: `'${name}' is not on the loaded SEBI register.` };
  }

  function analyze(text, claimedName) {
    const reasons = matchRules(text), reassure = [];
    for (const url of findUrls(text)) {
      const f = checkUrl(url);
      if (f.flags.length === 1 && f.flags[0] === "known_broker_domain") reassure.push(`${f.host} is the official domain of a known broker or exchange.`);
      else if (f.weight > 0) {
        const pretty = f.flags.map((x) => x.replace("lookalike_of:", "looks like ").replaceAll("_", " ")).join(", ");
        reasons.push({ kind: "link", weight: f.weight, text: `Suspicious link (${pretty}).`, evidence: f.host });
      }
    }
    const ruleIds = new Set(reasons.map((r) => r.kind));
    const lower = text.toLowerCase(), T = cps(text);
    for (const handle of findUpi(text)) {
      const provider = handle.split("@")[1];
      if (provider.startsWith("valid") && provider.length > 5) {
        reassure.push("Uses SEBI's '@valid' handle format for registered intermediaries. Confirm it on SEBI Check before paying.");
        continue;
      }
      const idx = cpIndex(lower, lower.indexOf(handle));
      if ([...ruleIds].some((k) => investment.has(k)) || payAsk.test(cpSlice(T, idx - 60, idx)))
        reasons.push({ kind: "upi_handle", weight: 0.5, evidence: handle,
          text: "This is an ordinary UPI handle, not SEBI's '@valid' format. Registered brokers and advisers collect investor money through '@valid' handles." });
    }
    regNoRe.lastIndex = 0;
    for (const m of text.toUpperCase().matchAll(regNoRe)) {
      const reg = m[1], e = byReg.get(reg);
      if (e) reassure.push(`${reg} is on the register as ${e.name} (${e.category}). Check that the person messaging you really is ${e.name}: scammers copy real numbers.`);
      else reasons.push({ kind: "fake_registration", weight: 0.7, evidence: reg, text: `${reg} is not on the loaded register. It may be fake or the register may be out of date.` });
    }
    if (claimedName) {
      const rf = lookupName(claimedName);
      if (rf.match) reassure.push(rf.note);
      else reasons.push({ kind: "unregistered_entity", weight: 0.5, text: rf.note, evidence: claimedName });
    }
    const ruleP = 1 - reasons.reduce((p, r) => p * (1 - Math.max(0, Math.min(1, r.weight))), 1);
    const mp = tm ? tm.prob(normalise(text)) : null;
    let p = ruleP;
    if (mp !== null) { p = (1 - config.model_weight) * ruleP + config.model_weight * mp; if (ruleP >= 0.85) p = Math.max(p, 0.7); }
    let score = roundHalfEven(100 * p);
    const kinds = new Set(reasons.map((r) => r.kind));
    const isAlert = findUrls(text).length === 0 && alert.mask.test(text) && alert.verb.test(text) && !alert.ask.test(text) && [...kinds].every((k) => k === "call_this_number");
    if (isAlert) { score = Math.min(score, config.alert.cap); reassure.push(config.alert.note); }
    const level = score >= config.high_at ? "high" : score >= config.flag_at ? "medium" : "low";
    const steps = [];
    if (level !== "low") {
      steps.push("Do not click the link, call the number, pay, or share an OTP, PIN, PAN or bank details.");
      if ([...kinds].some((k) => investment.has(k)) || ["upi_handle", "fake_registration", "unregistered_entity"].some((k) => kinds.has(k))) steps.push(config.sebi_note);
      else steps.push("Check with the bank, courier or office directly, through its own app or the number on its official website.");
      steps.push("Report the message on Sanchar Saathi (Chakshu). If you've already paid or shared details, call 1930 or report at cybercrime.gov.in.");
    } else steps.push("No strong warning signs found. If it asks for money or details, still check with the sender through its official app or website.");
    reasons.sort((a, b) => b.weight - a.weight);
    return { score, level, reasons, reassurances: reassure, model_probability: mp === null ? null : Math.round(mp * 1000) / 1000, next_steps: steps };
  }
  return { analyze, matchRules, normalise };
}
