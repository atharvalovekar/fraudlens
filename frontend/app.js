const $ = (id) => document.getElementById(id);
function li(parent, text, evidence) {
  const el = document.createElement("li");
  el.textContent = text;
  if (evidence) { const c = document.createElement("code"); c.textContent = evidence; el.append(" ", c); }
  parent.append(el);
}
$("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = { text: $("text").value, claimed_name: $("name").value || null };
  const res = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) { alert("Couldn't check that. Is the text empty or too long?"); return; }
  const v = await res.json();
  $("num").textContent = v.score; $("num").className = v.level;
  $("lvl").textContent = v.level + " risk"; $("lvl").className = v.level;
  for (const id of ["reasons", "ok", "steps"]) $(id).replaceChildren();
  if (!v.reasons.length) li($("reasons"), "None found.");
  v.reasons.forEach((r) => li($("reasons"), r.text, r.evidence));
  $("okh").hidden = !v.reassurances.length;
  v.reassurances.forEach((t) => li($("ok"), t));
  v.next_steps.forEach((t) => li($("steps"), t));
  $("model").textContent = v.model_probability == null ? "" : `Text model probability: ${v.model_probability} (trained on synthetic examples only).`;
  $("out").hidden = false;
});
