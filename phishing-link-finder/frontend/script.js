const $ = id => document.getElementById(id);
const LEVELS = {
  high: ["⚠ Likely phishing", "High risk", "var(--bad)", 92, "Don’t enter any password until you have verified the sender."],
  medium: ["? Suspicious", "Medium risk", "var(--warn)", 55, "Check with the sender before you open it."],
  low: ["✓ No warning signs", "Low risk", "var(--mint)", 10, "This is not a guarantee. New scam links can slip through."],
  unknown: ["? Not fully checked", "Unknown", "var(--muted)", 0, "VirusTotal gave no result, so don’t treat this link as safe."]
};

async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "The server didn’t answer. Try again in a minute.");
  return data;
}

$("form").addEventListener("submit", async e => {
  e.preventDefault();
  const url = $("url").value.trim();
  $("btn").disabled = true;
  $("result").hidden = true;
  $("status").textContent = "Checking…";
  try {
    let data = await api("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    // New links take a while to scan. Wait 20s between tries to respect the free API limit.
    for (let i = 0; data.pending && i < 4; i++) {
      $("status").textContent = "VirusTotal is scanning this new link…";
      await new Promise(r => setTimeout(r, 20000));
      const next = await api(`/api/analysis/${encodeURIComponent(data.id)}`);
      data = next.pending ? data : { ...data, ...(await api("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, stats: next.stats })
      })) };
    }
    show(data);
    save(url, data.level);
    $("status").textContent = "";
  } catch (err) {
    $("status").textContent = err.message;
  }
  $("btn").disabled = false;
});

function show(data) {
  const [verdict, risk, color, width, advice] = LEVELS[data.level];
  $("result").hidden = false;
  $("result").style.setProperty("--c", color);
  $("verdict").textContent = verdict;
  $("risk").textContent = risk;
  $("advice").textContent = advice;
  $("bar").style.cssText = `width:${width}%;background:${color}`;
  $("reasons").replaceChildren(...data.reasons.map(t => Object.assign(document.createElement("li"), { textContent: t })));
  $("explain").textContent = "The purple piece is the real domain.";
  $("pieces").replaceChildren(...data.pieces.map(p => {
    const b = Object.assign(document.createElement("button"), { textContent: p.text, className: p.kind, type: "button" });
    b.onclick = () => $("explain").textContent = p.note;
    return b;
  }));
}

function load() {
  try { return JSON.parse(localStorage.getItem("recent")) || []; } catch { return []; }
}
function save(url, level) {
  const list = [{ url, level }, ...load().filter(x => x.url !== url)].slice(0, 5);
  try { localStorage.setItem("recent", JSON.stringify(list)); } catch {}
  render(list);
}
function render(list) {
  $("recent").replaceChildren(...list.map(x => {
    const li = document.createElement("li");
    const a = Object.assign(document.createElement("span"), { textContent: x.url });
    const b = Object.assign(document.createElement("span"), { textContent: LEVELS[x.level][0] });
    b.style.color = LEVELS[x.level][2];
    li.append(a, b);
    return li;
  }));
}
render(load());
