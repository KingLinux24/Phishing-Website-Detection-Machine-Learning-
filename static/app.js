(() => {
  const $ = (id) => document.getElementById(id);
  const form = $("form"), urlInput = $("url"), go = $("go");
  const CIRC = 2 * Math.PI * 58; // matches r=58 in the SVG

  function setLoading(on) {
    go.disabled = on;
    go.querySelector(".lbl").hidden = on;
    go.querySelector(".spin").hidden = !on;
  }

  function showError(msg) {
    $("result").hidden = true;
    const e = $("error");
    e.textContent = msg;
    e.hidden = false;
  }

  function levelOf(p) { return p >= 0.5 ? "bad" : p >= 0.25 ? "warn" : "safe"; }

  function render(r) {
    $("error").hidden = true;
    const p = r.phishing_probability, lvl = levelOf(p);
    const res = $("result");
    res.dataset.level = lvl;
    res.hidden = false;
    res.style.animation = "none"; void res.offsetWidth; res.style.animation = "";

    const text = {
      bad: ["PHISHING LIKELY", "This looks like a phishing website. Don't enter any information."],
      warn: ["SUSPICIOUS", "Some signals look off. Proceed with caution."],
      safe: ["LOOKS SAFE", "No strong phishing indicators were found."],
    }[lvl];
    $("badge").textContent = text[0];
    $("headline").textContent = text[1];
    $("host").textContent = r.url;
    $("pct").textContent = Math.round(p * 100) + "%";
    $("metaModel").textContent = r.model ? "Model: " + r.model : "";
    $("metaMode").textContent = r.mode === "url+content" ? "URL + page content analyzed" : "URL-only analysis";

    const note = $("note");
    note.hidden = !r.note;
    note.textContent = r.note || "";

    const arc = $("arc");
    arc.style.strokeDasharray = CIRC;
    arc.style.strokeDashoffset = CIRC;
    requestAnimationFrame(() => requestAnimationFrame(() => {
      arc.style.strokeDashoffset = CIRC * (1 - Math.max(p, 0.02));
    }));

    const ul = $("signals");
    ul.replaceChildren();
    const icons = { bad: "!", warn: "!", good: "✓" };
    (r.signals || []).forEach((s, i) => {
      const li = document.createElement("li");
      li.className = s.level;
      li.style.animationDelay = i * 50 + "ms";
      const ic = document.createElement("span");
      ic.className = "ic";
      ic.textContent = icons[s.level];
      const t = document.createElement("span");
      t.textContent = s.text; // textContent: never inject server/user strings as HTML
      li.append(ic, t);
      ul.append(li);
    });
    res.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function analyze() {
    const url = urlInput.value.trim();
    if (!url) return;
    setLoading(true);
    try {
      const resp = await fetch("/api/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, fetch: $("fetch").checked }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Something went wrong.");
      render(data);
    } catch (err) {
      showError(err.message || "Could not reach the server.");
    } finally {
      setLoading(false);
    }
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); analyze(); });

  document.querySelectorAll(".examples button").forEach((b) =>
    b.addEventListener("click", () => {
      urlInput.value = b.dataset.url;
      // Examples are made-up / unsafe addresses: never download them.
      if (!b.dataset.url.includes("wikipedia")) $("fetch").checked = false;
      analyze();
    })
  );
})();
