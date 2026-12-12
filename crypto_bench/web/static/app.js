// Frontend logic for the Classical Cryptanalysis Platform

const FORMULAS = {
  caesar: "E_k(x) = (x + k) mod 26",
  substitution: "E_σ(x) = σ(x), σ ∈ S_26",
  vigenere: "E_K(x_i) = (x_i + K_{i mod L}) mod 26"
};

let lastAnalysisData = null;
let cachedSummaryData = null;
let lastChallengeResults = [];
let freqChartState = null;
let iocChartState = null;

// Entry Splash Screen: subtle progressive decode animation + transition into platform
function runIntroDecodeAnimation() {
  const target = "CRYPTANALYSE CLASSIQUE ADAPTATIVE";
  const el = document.getElementById("intro-decode-text");
  const tag = document.getElementById("intro-decode-status");
  if (!el || !tag) return;

  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let step = 0;
  tag.textContent = "ANALYSE STATISTIQUE";
  const timer = setInterval(() => {
    let out = "";
    for (let i = 0; i < target.length; i++) {
      if (target[i] === " ") {
        out += " ";
      } else if (i < step) {
        out += target[i];
      } else {
        out += letters[(i * 7 + step * 3) % letters.length];
      }
    }
    el.textContent = out;
    step += 1;
    if (step > target.length) {
      clearInterval(timer);
      tag.textContent = "SYSTÈME PRÊT";
    }
  }, 38);
}

runIntroDecodeAnimation();

function enterPlatform() {
  const intro = document.getElementById("intro-screen");
  const shell = document.getElementById("app-shell");
  if (!intro || !shell) return;
  intro.classList.add("intro-leaving");
  setTimeout(() => {
    intro.classList.add("hidden");
    intro.classList.remove("intro-leaving");
    shell.classList.remove("hidden");
  }, 220);
}

function returnToIntro() {
  const intro = document.getElementById("intro-screen");
  const shell = document.getElementById("app-shell");
  if (!intro || !shell) return;
  shell.classList.add("hidden");
  intro.classList.remove("hidden");
  runIntroDecodeAnimation();
}

document.getElementById("btn-enter-platform").addEventListener("click", enterPlatform);
document.getElementById("btn-back-intro").addEventListener("click", returnToIntro);
document.getElementById("btn-back-intro").addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") returnToIntro();
});

// Navigation tabs
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "benchmark") {
      loadBenchmarkSummary();
    }
  });
});

// Formula update in Encrypt tab
document.getElementById("enc-cipher").addEventListener("change", (e) => {
  document.getElementById("enc-formula").textContent = FORMULAS[e.target.value] || "";
});

// Presets using real encryption endpoint + automatic analysis launch for 1-click demo
async function loadPreset(mode, autoAnalyze = true) {
  const samples = {
    caesar: {
      cipher: "caesar",
      key: "14",
      preserve: true,
      text: "La cryptanalyse classique etudie la structure statistique des messages chiffres afin de retrouver la cle secrete sans connaitre l algorithme employe a l avance. Meme sur un texte de longueur moderee, l analyse des frequences et le classement linguistique permettent d identifier immediatement le decalage exact."
    },
    subst: {
      cipher: "substitution",
      key: "CRYPTOGRAPHIE",
      preserve: true,
      text: "Lorsqu un chiffrement monoalphabetique remplace chaque lettre de l alphabet par un autre symbole selon une bijection fixe, l indice de coincidence reste identique a celui du francais naturel. Pour briser ce schema plus efficacement qu une simple comparaison de rangs, on applique une heuristique de recuit simule guidee par les quadrigrammes."
    },
    vig: {
      cipher: "vigenere",
      key: "SECURITY",
      preserve: true,
      text: "Polyalphabetic substitution hides single letter frequencies by cycling through multiple Caesar shifts determined by a secret keyword. Nevertheless, Friedman's index of coincidence and Kasiski's repeated n-gram examination expose the hidden period, reducing the entire problem to independent single-column frequency attacks."
    },
    nospace: {
      cipher: "vigenere",
      key: "ANALYSE",
      preserve: false,
      text: "Dans ce scenario sans aucun espace ni ponctuation les indicateurs statistiques tels que l indice de coincidence et l examen de Kasiski parviennent tout de meme a isoler la longueur de la cle et a dechiffrer integralement le flux de caracteres."
    }
  };
  const cfg = samples[mode];
  const resp = await fetch("/api/encrypt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cipher: cfg.cipher, key: cfg.key, text: cfg.text, preserve_layout: cfg.preserve })
  });
  const data = await resp.json();
  document.getElementById("cipher-input").value = data.ciphertext;
  document.getElementById("lang-select").value = "auto";
  if (autoAnalyze) {
    document.getElementById("btn-analyze").click();
  }
}

document.getElementById("preset-caesar").addEventListener("click", () => loadPreset("caesar", true));
document.getElementById("preset-subst").addEventListener("click", () => loadPreset("subst", true));
document.getElementById("preset-vig").addEventListener("click", () => loadPreset("vig", true));
document.getElementById("preset-nospace").addEventListener("click", () => loadPreset("nospace", true));

// Frequency Bar Chart with hover inspection
function drawFrequencyChart(canvasId, alphabet, obs, ref, highlightIdx = -1) {
  freqChartState = { alphabet, obs, ref };
  const canvas = document.getElementById(canvasId);
  const ctx = canvas.getContext("2d");
  const W = canvas.width;
  const H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, W, H);

  const padL = 40, padR = 14, padT = 28, padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxVal = Math.max(0.16, ...obs, ...ref) * 1.1;

  ctx.strokeStyle = "#e2e8f0";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#64748b";
  ctx.font = "11px Inter, sans-serif";
  for (let g = 0; g <= 4; g++) {
    const val = (maxVal * g) / 4;
    const y = padT + plotH - (val / maxVal) * plotH;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(W - padR, y);
    ctx.stroke();
    ctx.fillText(`${(val * 100).toFixed(0)}%`, 6, y + 4);
  }

  ctx.strokeStyle = "#94a3b8";
  ctx.beginPath();
  ctx.moveTo(padL, padT);
  ctx.lineTo(padL, padT + plotH);
  ctx.lineTo(W - padR, padT + plotH);
  ctx.stroke();

  const slotW = plotW / alphabet.length;
  const barW = Math.max(3, slotW * 0.37);

  alphabet.forEach((ch, idx) => {
    const x0 = padL + idx * slotW + 2;
    if (idx === highlightIdx) {
      ctx.fillStyle = "rgba(37, 99, 235, 0.08)";
      ctx.fillRect(padL + idx * slotW, padT, slotW, plotH);
    }
    const hObs = (obs[idx] / maxVal) * plotH;
    const hRef = (ref[idx] / maxVal) * plotH;

    ctx.fillStyle = idx === highlightIdx ? "#2563eb" : "#1e40af";
    ctx.fillRect(x0, padT + plotH - hObs, barW, hObs);

    ctx.fillStyle = "#d97706";
    ctx.fillRect(x0 + barW + 1, padT + plotH - hRef, barW, hRef);

    ctx.fillStyle = idx === highlightIdx ? "#1e40af" : "#334155";
    ctx.font = idx === highlightIdx ? "bold 11px Consolas, monospace" : "10px Consolas, monospace";
    ctx.fillText(ch, x0 + 2, H - 9);
  });

  ctx.fillStyle = "#1e40af";
  ctx.fillRect(W - 220, 8, 10, 10);
  ctx.fillStyle = "#0f172a";
  ctx.font = "11px Inter, sans-serif";
  ctx.fillText("Observé", W - 205, 17);

  ctx.fillStyle = "#d97706";
  ctx.fillRect(W - 135, 8, 10, 10);
  ctx.fillStyle = "#0f172a";
  ctx.fillText("Référence langue", W - 120, 17);
}

document.getElementById("freq-canvas").addEventListener("mousemove", (e) => {
  if (!freqChartState) return;
  const canvas = e.currentTarget;
  const rect = canvas.getBoundingClientRect();
  const x = ((e.clientX - rect.left) / rect.width) * canvas.width;
  const padL = 40, padR = 14;
  const plotW = canvas.width - padL - padR;
  const idx = Math.floor(((x - padL) / plotW) * freqChartState.alphabet.length);
  const info = document.getElementById("freq-hover-info");
  if (idx >= 0 && idx < freqChartState.alphabet.length) {
    const ch = freqChartState.alphabet[idx];
    const o = (freqChartState.obs[idx] * 100).toFixed(2);
    const r = (freqChartState.ref[idx] * 100).toFixed(2);
    info.textContent = `${ch} : Obs ${o}% | Réf ${r}%`;
    drawFrequencyChart("freq-canvas", freqChartState.alphabet, freqChartState.obs, freqChartState.ref, idx);
  }
});

// Periodic IoC Line Chart with hover inspection
function drawIoCChart(canvasId, periodicIocMap, lang, highlightIdx = -1) {
  const entries = Object.entries(periodicIocMap).map(([k, v]) => [Number(k), Number(v)]);
  iocChartState = { periodicIocMap, lang, entries };
  const canvas = document.getElementById(canvasId);
  const ctx = canvas.getContext("2d");
  const W = canvas.width;
  const H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, W, H);

  if (entries.length === 0) return;

  const padL = 48, padR = 16, padT = 24, padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxY = Math.max(0.095, ...entries.map((e) => e[1])) * 1.08;
  const minY = 0.02;

  const toX = (i) => padL + (i / Math.max(1, entries.length - 1)) * plotW;
  const toY = (v) => padT + plotH - ((v - minY) / (maxY - minY)) * plotH;

  ctx.strokeStyle = "#94a3b8";
  ctx.beginPath();
  ctx.moveTo(padL, padT);
  ctx.lineTo(padL, padT + plotH);
  ctx.lineTo(W - padR, padT + plotH);
  ctx.stroke();

  const targetIoc = lang === "fr" ? 0.0778 : 0.0667;
  [
    { val: targetIoc, color: "#059669", label: `IoC ${lang.toUpperCase()} (${targetIoc})` },
    { val: 0.0385, color: "#64748b", label: "Aléatoire (0.0385)" }
  ].forEach((ref) => {
    const y = toY(ref.val);
    ctx.save();
    ctx.setLineDash([5, 4]);
    ctx.strokeStyle = ref.color;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(W - padR, y);
    ctx.stroke();
    ctx.restore();
    ctx.fillStyle = ref.color;
    ctx.font = "10.5px Inter, sans-serif";
    ctx.fillText(ref.label, padL + 6, y - 4);
  });

  ctx.strokeStyle = "#1e40af";
  ctx.lineWidth = 2.3;
  ctx.beginPath();
  entries.forEach(([, val], idx) => {
    const x = toX(idx);
    const y = toY(val);
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  entries.forEach(([period, val], idx) => {
    const x = toX(idx);
    const y = toY(val);
    const isHover = idx === highlightIdx;
    ctx.fillStyle = isHover ? "#d97706" : (val >= 0.058 && period >= 2 ? "#059669" : "#1e40af");
    ctx.beginPath();
    ctx.arc(x, y, isHover ? 6 : 4, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = isHover ? "#1e40af" : "#334155";
    ctx.font = isHover ? "bold 11px Consolas, monospace" : "10px Consolas, monospace";
    ctx.fillText(`${period}`, x - 4, H - 9);
  });

  ctx.fillStyle = "#64748b";
  ctx.font = "10px Inter, sans-serif";
  ctx.fillText(maxY.toFixed(3), 5, padT + 8);
  ctx.fillText(minY.toFixed(3), 5, padT + plotH);
}

document.getElementById("ioc-canvas").addEventListener("mousemove", (e) => {
  if (!iocChartState || iocChartState.entries.length === 0) return;
  const canvas = e.currentTarget;
  const rect = canvas.getBoundingClientRect();
  const x = ((e.clientX - rect.left) / rect.width) * canvas.width;
  const padL = 48, padR = 16;
  const plotW = canvas.width - padL - padR;
  const ratio = (x - padL) / plotW;
  const idx = Math.round(ratio * (iocChartState.entries.length - 1));
  if (idx >= 0 && idx < iocChartState.entries.length) {
    const [period, val] = iocChartState.entries[idx];
    document.getElementById("ioc-hover-info").textContent = `L=${period} → IoC=${val.toFixed(4)}`;
    drawIoCChart("ioc-canvas", iocChartState.periodicIocMap, iocChartState.lang, idx);
  }
});

// Annealing Convergence Canvas
function drawConvergenceChart(canvasId, conv) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || !conv || conv.length === 0) return;
  const ctx = canvas.getContext("2d");
  const W = canvas.width;
  const H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, W, H);

  const padL = 56, padR = 16, padT = 20, padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const scores = conv.map((c) => c.score);
  const minS = Math.min(...scores) - 30;
  const maxS = Math.max(...scores) + 30;

  ctx.strokeStyle = "#94a3b8";
  ctx.beginPath();
  ctx.moveTo(padL, padT);
  ctx.lineTo(padL, padT + plotH);
  ctx.lineTo(W - padR, padT + plotH);
  ctx.stroke();

  ctx.strokeStyle = "#059669";
  ctx.lineWidth = 2.2;
  ctx.beginPath();
  conv.forEach((pt, idx) => {
    const x = padL + (idx / Math.max(1, conv.length - 1)) * plotW;
    const y = padT + plotH - ((pt.score - minS) / Math.max(1, maxS - minS)) * plotH;
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  ctx.fillStyle = "#64748b";
  ctx.font = "10.5px Inter, sans-serif";
  ctx.fillText(maxS.toFixed(0), 6, padT + 10);
  ctx.fillText(minS.toFixed(0), 6, padT + plotH);
  ctx.fillText("Itération 0", padL, H - 8);
  ctx.fillText(`Itération ${conv[conv.length - 1].step}`, W - 95, H - 8);
}

function renderKeyMapping(cipher, key) {
  const card = document.getElementById("key-mapping-card");
  const grid = document.getElementById("key-mapping-grid");
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("");
  grid.innerHTML = "";

  if (cipher === "substitution" && typeof key === "string" && key.length === 26) {
    card.classList.remove("hidden");
    alpha.forEach((ch, idx) => {
      const cell = document.createElement("div");
      cell.className = "alpha-cell";
      cell.innerHTML = `<span>${ch}</span><strong>${key[idx]}</strong>`;
      grid.appendChild(cell);
    });
  } else if (cipher === "caesar") {
    const shift = Number(key) || 0;
    card.classList.remove("hidden");
    alpha.forEach((ch, idx) => {
      const cell = document.createElement("div");
      cell.className = "alpha-cell";
      cell.innerHTML = `<span>${ch}</span><strong>${alpha[(idx + shift) % 26]}</strong>`;
      grid.appendChild(cell);
    });
  } else {
    card.classList.add("hidden");
  }
}

function renderExtraDiagnostics(data) {
  const card = document.getElementById("extra-diag-card");
  const title = document.getElementById("extra-diag-title");
  const body = document.getElementById("extra-diag-body");
  const diag = data.attack_result.diagnostics || {};
  const cands = data.attack_result.candidates || [];

  if (data.final_cipher === "substitution" && diag.convergence && diag.convergence.length > 0) {
    card.classList.remove("hidden");
    title.textContent = "Trajectoire d'optimisation — Recuit Simulé (4-grammes)";
    body.innerHTML = `<canvas id="conv-canvas" width="900" height="210"></canvas>`;
    drawConvergenceChart("conv-canvas", diag.convergence);
  } else if (data.final_cipher === "caesar" && cands.length > 0) {
    card.classList.remove("hidden");
    title.textContent = "Classement des 5 meilleurs décalages César";
    body.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Décalage k</th><th>Lettre</th><th>Score ling.</th><th>χ²</th><th>Extrait déchiffré</th></tr></thead>
      <tbody>${cands.map((c) => `<tr>
        <td><strong>${c.key}</strong></td>
        <td class="mono">${c.key_letter || ""}</td>
        <td><strong>${c.linguistic_score}</strong>/100</td>
        <td>${c.chi2 ?? "—"}</td>
        <td class="muted">${(c.plaintext || "").slice(0, 120)}</td>
      </tr>`).join("")}</tbody>
    </table></div>`;
  } else if (data.final_cipher === "vigenere") {
    card.classList.remove("hidden");
    title.textContent = "Analyse par colonnes et longueurs candidates (Vigenère)";
    let html = "";
    if (diag.columns && diag.columns.length > 0) {
      html += `<h4 class="sub-title" style="margin-top:0;">Décomposition par colonne pour la clé retrouvée (${data.attack_result.recovered_key})</h4>
      <div class="table-wrap" style="margin-bottom:1rem;"><table>
        <thead><tr><th>Colonne</th><th>Lettre clé</th><th>Décalage</th><th>Taille colonne</th><th>IoC colonne</th><th>χ² après décalage</th></tr></thead>
        <tbody>${diag.columns.map((col) => `<tr>
          <td><strong>#${col.column}</strong></td>
          <td class="mono text-cobalt"><strong>${col.key_letter}</strong></td>
          <td>+${col.shift}</td>
          <td>${col.length}</td>
          <td>${col.column_ioc}</td>
          <td>${col.decrypted_chi2}</td>
        </tr>`).join("")}</tbody>
      </table></div>`;
    }
    if (cands.length > 0) {
      html += `<h4 class="sub-title">Longueurs de clé candidates évaluées</h4>
      <div class="table-wrap"><table>
        <thead><tr><th>Longueur L</th><th>Clé candidate</th><th>Score ling.</th><th>Log-vraisemblance 4-gr</th><th>Extrait</th></tr></thead>
        <tbody>${cands.map((c) => `<tr>
          <td><strong>${c.key_length ?? (c.key || "").length}</strong></td>
          <td class="mono"><strong>${c.key}</strong></td>
          <td><strong>${c.linguistic_score}</strong>/100</td>
          <td>${c.ngram_ll ?? "—"}</td>
          <td class="muted">${(c.plaintext || "").slice(0, 100)}</td>
        </tr>`).join("")}</tbody>
      </table></div>`;
    }
    body.innerHTML = html;
  } else {
    card.classList.add("hidden");
  }
}

// Blind Analysis trigger
document.getElementById("btn-analyze").addEventListener("click", async () => {
  const ciphertext = document.getElementById("cipher-input").value.trim();
  if (!ciphertext) return;
  const lang = document.getElementById("lang-select").value;
  const compareAll = document.getElementById("compare-all-check").checked;

  const btn = document.getElementById("btn-analyze");
  btn.disabled = true;
  btn.textContent = "Analyse en cours...";

  try {
    const resp = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ciphertext, lang, compare_all: compareAll })
    });
    const data = await resp.json();
    if (!resp.ok) {
      alert(data.error || "Erreur d'analyse");
      return;
    }
    lastAnalysisData = data;

    document.getElementById("analyze-results").classList.remove("hidden");
    const warnBox = document.getElementById("short-text-warning");
    if (data.alpha_length < 50) {
      warnBox.classList.remove("hidden");
      const altList = (data.alternative_results || [])
        .map((a) => `${escHtml(a.cipher_family).toUpperCase()} (${escHtml(a.recovered_key)}: ${a.linguistic_score}/100)`)
        .join(" · ");
      document.getElementById("short-text-warning-msg").innerHTML =
        `<strong>Message très court (${data.alpha_length} lettres) :</strong> les méthodes statistiques deviennent pleinement fiables à partir de <strong>50 à 200 caractères</strong>.` +
        (altList ? `<br><span class="muted">Hypothèses alternatives évaluées : ${altList}</span>` : "");
    } else {
      warnBox.classList.add("hidden");
    }
    document.getElementById("res-cipher").textContent = data.final_cipher.toUpperCase();
    document.getElementById("res-confidence").textContent =
      `Prior stat: ${data.statistical.predicted_cipher.toUpperCase()} (${(data.statistical.confidence * 100).toFixed(0)}%)`;
    document.getElementById("res-attack").textContent = data.selected_attack;
    document.getElementById("res-lang").textContent =
      `Langue: ${data.detected_language.toUpperCase()} · ${data.alpha_length} lettres`;
    document.getElementById("res-key").textContent = String(data.attack_result.recovered_key);
    document.getElementById("res-ioc").textContent =
      `IoC: ${data.statistical.global_ioc} (pic L=${data.statistical.best_period}: ${data.statistical.best_periodic_ioc})`;
    document.getElementById("res-score").textContent = `${data.attack_result.linguistic_score} / 100`;
    document.getElementById("res-entropy").textContent =
      `Entropie H: ${data.statistical.shannon_entropy} → ${data.statistical.plain_shannon_entropy} bits`;
    document.getElementById("res-time-badge").textContent = `${data.total_elapsed_ms.toFixed(1)} ms`;
    document.getElementById("res-chi2-delta").textContent =
      `χ² chiffré: ${data.statistical.ciphertext_chi2} → χ² clair: ${data.statistical.plaintext_chi2}`;
    document.getElementById("res-plaintext").textContent = data.attack_result.recovered_plaintext;

    const reasonList = document.getElementById("res-reasoning");
    reasonList.innerHTML = "";
    data.statistical.reasoning.forEach((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      reasonList.appendChild(li);
    });

    const kasBox = document.getElementById("res-kasiski");
    kasBox.innerHTML = "";
    if (data.charts.kasiski_candidates.length === 0) {
      kasBox.innerHTML = `<span class="muted">Aucune répétition de trigramme détectée</span>`;
    } else {
      data.charts.kasiski_candidates.forEach((c) => {
        const span = document.createElement("span");
        span.className = "chip";
        span.textContent = `L=${c.length} (score ${c.score})`;
        kasBox.appendChild(span);
      });
    }

    renderKeyMapping(data.final_cipher, data.attack_result.recovered_key);
    drawFrequencyChart("freq-canvas", data.charts.alphabet, data.charts.observed_freq, data.charts.reference_freq);
    drawIoCChart("ioc-canvas", data.charts.periodic_ioc, data.detected_language);
    renderExtraDiagnostics(data);

    const compCard = document.getElementById("comparison-card");
    const compBody = document.querySelector("#comparison-table tbody");
    compBody.innerHTML = "";
    if (data.comparison && data.comparison.length > 0) {
      compCard.classList.remove("hidden");
      data.comparison.forEach((row) => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><strong>${row.cipher_family.toUpperCase()}</strong></td>
          <td>${row.attack_name}</td>
          <td class="mono">${row.recovered_key}</td>
          <td><strong>${row.linguistic_score}</strong>/100</td>
          <td>${row.elapsed_ms.toFixed(2)} ms</td>
          <td class="muted">${row.preview}</td>
        `;
        compBody.appendChild(tr);
      });
    } else {
      compCard.classList.add("hidden");
    }
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg> Lancer l'Analyse`;
  }
});

document.getElementById("btn-copy-plain").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("res-plaintext").textContent);
});

document.getElementById("btn-export-analysis").addEventListener("click", () => {
  if (!lastAnalysisData) return;
  const blob = new Blob([JSON.stringify(lastAnalysisData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "diagnostic_cryptanalyse.json";
  a.click();
  URL.revokeObjectURL(url);
});

// Encryption Playground
let lastEncryptedText = "";
const DEFAULT_SAMPLE_PLAIN =
  "La securite des protocoles repose sur la solidite mathematique des primitives cryptographiques, " +
  "mais aussi sur l analyse rigoureuse des faiblesses statistiques. Plus un cryptogramme classique " +
  "est long, plus sa signature frequentielle devient exploitable par un banc d essai automatise.";

function updateEncryptLengthStatus() {
  const txt = document.getElementById("enc-plain").value || "";
  const alphaCount = txt.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-zA-Z]/g, "").length;
  const el = document.getElementById("enc-length-status");
  if (!el) return;
  if (alphaCount < 40) {
    el.innerHTML = `<strong class="text-crimson">${alphaCount} lettres</strong> — Trop court pour une attaque statistique aveugle fiable (utilisez au moins <strong>50 à 150 lettres</strong> pour Vigenère/Substitution).`;
  } else if (alphaCount < 120) {
    el.innerHTML = `<strong class="text-amber">${alphaCount} lettres</strong> — Suffisant pour César et Vigenère court ; 150+ lettres conseillées pour la Substitution.`;
  } else {
    el.innerHTML = `<strong class="text-emerald">${alphaCount} lettres</strong> — Longueur optimale pour l'Analyseur Aveugle.`;
  }
}

function invalidateEncryptedPreview() {
  lastEncryptedText = "";
  document.getElementById("enc-output-box").classList.add("hidden");
  document.getElementById("btn-send-to-analyzer").classList.add("hidden");
}

document.getElementById("enc-plain").addEventListener("input", () => {
  updateEncryptLengthStatus();
  invalidateEncryptedPreview();
});
document.getElementById("enc-cipher").addEventListener("change", invalidateEncryptedPreview);
document.getElementById("enc-key").addEventListener("input", invalidateEncryptedPreview);
document.getElementById("enc-preserve").addEventListener("change", invalidateEncryptedPreview);

document.getElementById("btn-fill-sample-plain").addEventListener("click", () => {
  document.getElementById("enc-plain").value = DEFAULT_SAMPLE_PLAIN;
  updateEncryptLengthStatus();
  invalidateEncryptedPreview();
});
updateEncryptLengthStatus();

document.getElementById("btn-encrypt").addEventListener("click", async () => {
  const cipher = document.getElementById("enc-cipher").value;
  const key = document.getElementById("enc-key").value.trim();
  const text = document.getElementById("enc-plain").value;
  const preserve_layout = document.getElementById("enc-preserve").checked;

  const resp = await fetch("/api/encrypt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cipher, key: key || null, text, preserve_layout })
  });
  const data = await resp.json();
  if (!resp.ok) {
    alert(data.error || "Erreur");
    return;
  }
  lastEncryptedText = data.ciphertext;
  document.getElementById("enc-used-key").textContent = data.key;
  document.getElementById("enc-alpha-len").textContent = data.alpha_length;
  document.getElementById("enc-cipher-out").textContent = data.ciphertext;
  const shortWarn = document.getElementById("enc-short-warn");
  if (data.alpha_length < 50 && cipher !== "caesar") {
    document.getElementById("enc-warn-len").textContent = String(data.alpha_length);
    shortWarn.classList.remove("hidden");
  } else {
    shortWarn.classList.add("hidden");
  }
  document.getElementById("enc-output-box").classList.remove("hidden");
  document.getElementById("btn-send-to-analyzer").classList.remove("hidden");
});

document.getElementById("btn-send-to-analyzer").addEventListener("click", () => {
  document.getElementById("cipher-input").value = lastEncryptedText;
  document.querySelector('.tab-btn[data-tab="analyzer"]').click();
  document.getElementById("btn-analyze").click();
});

// Benchmark Tab
async function loadBenchmarkSummary() {
  const resp = await fetch("/api/summary");
  const data = await resp.json();
  if (!data.available) {
    document.getElementById("bench-meta-info").textContent =
      "Aucun benchmark sauvegardé. Cliquez sur 'Recalculer le Benchmark'.";
    return;
  }
  cachedSummaryData = data;
  renderBenchmark(data);
}

function renderSummaryRows(data, familyFilter) {
  const sumBody = document.querySelector("#bench-summary-table tbody");
  sumBody.innerHTML = "";
  data.summary_by_attack
    .filter((row) => familyFilter === "all" || row.cipher_family === familyFilter)
    .forEach((row) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${row.cipher_family.toUpperCase()}</strong></td>
        <td>${row.attack_name}</td>
        <td><strong class="text-emerald">${row.success_rate_pct}%</strong></td>
        <td>${row.exact_key_rate_pct}%</td>
        <td>${row.mean_char_acc_pct}%</td>
        <td>${row.mean_linguistic_score}</td>
        <td>${row.mean_time_ms.toFixed(2)}</td>
      `;
      sumBody.appendChild(tr);
    });
}

document.getElementById("bench-filter-family").addEventListener("change", (e) => {
  if (cachedSummaryData) {
    renderSummaryRows(cachedSummaryData, e.target.value);
  }
});

function renderBenchmark(data) {
  const meta = data.metadata;
  document.getElementById("bench-meta-info").textContent =
    `${meta.total_ciphertexts} cryptogrammes · ${meta.total_attack_runs} exécutions · Tailles testées : ${meta.lengths.join(", ")} lettres`;

  document.getElementById("bench-kpis").innerHTML = `
    <div class="kpi-card kpi-cobalt">
      <span class="kpi-label">Exécutions totales</span>
      <strong class="kpi-value">${meta.total_attack_runs}</strong>
      <span class="kpi-sub">${meta.total_ciphertexts} cryptogrammes FR/EN</span>
    </div>
    <div class="kpi-card kpi-slate">
      <span class="kpi-label">Classificateur statistique</span>
      <strong class="kpi-value text-cobalt">${meta.statistical_classifier_accuracy_pct}%</strong>
      <span class="kpi-sub">IoC + Kasiski + marge César</span>
    </div>
    <div class="kpi-card kpi-emerald">
      <span class="kpi-label">Pipeline aveugle vérifié</span>
      <strong class="kpi-value text-emerald">${meta.final_classifier_accuracy_pct}%</strong>
      <span class="kpi-sub">Identification sur ${meta.total_blind_runs} cas</span>
    </div>
    <div class="kpi-card kpi-amber">
      <span class="kpi-label">Clés Vigenère testées</span>
      <strong class="kpi-value text-amber">${meta.vigenere_key_lengths.join(" · ")}</strong>
      <span class="kpi-sub">Kasiski vs IoC vs Hybride</span>
    </div>
  `;

  renderSummaryRows(data, document.getElementById("bench-filter-family").value);

  const cm = data.classifier.statistical_confusion_matrix;
  const fams = ["caesar", "substitution", "vigenere"];
  const labels = { caesar: "César", substitution: "Substitution", vigenere: "Vigenère" };
  const cmBody = document.querySelector("#confusion-table tbody");
  cmBody.innerHTML = "";
  fams.forEach((t) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td><strong>${labels[t]}</strong></td>` +
      fams.map((p) => {
        const val = cm[t][p];
        const cls = t === p ? "cm-diag" : (val > 0 ? "cm-err" : "");
        return `<td class="${cls}">${val}</td>`;
      }).join("");
    cmBody.appendChild(tr);
  });

  const lenBody = document.querySelector("#clf-len-table tbody");
  lenBody.innerHTML = "";
  data.classifier.by_length.forEach((row) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${row.text_length}</strong></td>
      <td>${row.statistical_acc_pct}%</td>
      <td class="text-emerald"><strong>${row.final_acc_pct}%</strong></td>
      <td>${row.mean_char_acc_pct}%</td>
    `;
    lenBody.appendChild(tr);
  });

  const failBody = document.querySelector("#failures-table tbody");
  failBody.innerHTML = "";
  (data.attack_failures || []).forEach((row) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${row.sample_id}</td>
      <td>${row.cipher_family.toUpperCase()}</td>
      <td>${row.attack_name}</td>
      <td>${row.text_length}</td>
      <td>${row.key_length}</td>
      <td class="text-crimson"><strong>${row.char_accuracy_pct}%</strong></td>
      <td>${row.linguistic_score}</td>
    `;
    failBody.appendChild(tr);
  });

  const plots = [
    { file: "01_impact_taille_reussite.png", title: "1. Impact de la taille du texte sur la précision et le taux de réussite" },
    { file: "02_temps_execution.png", title: "2. Temps d'exécution moyen (échelle log-log)" },
    { file: "03_comparaison_attaques_synthese.png", title: "3. Synthèse comparative des 7 attaques (régime N ≥ 200)" },
    { file: "04_vigenere_heatmap_N_vs_L.png", title: "4. Vigenère : Impact combiné taille N × longueur de clé L" },
    { file: "05_classificateur_aveugle.png", title: "5. Matrice de confusion et précision d'identification selon N" },
    { file: "06_diagnostics_ioc_et_recuit.png", title: "6. Signature IoC périodique et convergence du recuit simulé" }
  ];
  const gallery = document.getElementById("plots-gallery");
  gallery.innerHTML = "";
  const ts = Date.now();
  plots.forEach((p) => {
    const div = document.createElement("div");
    div.className = "plot-item";
    const src = `/plots/${p.file}?t=${ts}`;
    div.innerHTML = `<img src="${src}" alt="${p.title}" /><p>${p.title}</p>`;
    div.addEventListener("click", () => {
      document.getElementById("modal-title").textContent = p.title;
      document.getElementById("modal-img").src = src;
      document.getElementById("plot-modal").classList.remove("hidden");
    });
    gallery.appendChild(div);
  });
}

document.getElementById("btn-export-bench-json").addEventListener("click", () => {
  if (!cachedSummaryData) return;
  const blob = new Blob([JSON.stringify(cachedSummaryData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "benchmark_summary.json";
  a.click();
  URL.revokeObjectURL(url);
});

// Modal close
document.getElementById("modal-close").addEventListener("click", () => {
  document.getElementById("plot-modal").classList.add("hidden");
});
document.querySelector(".modal-backdrop").addEventListener("click", () => {
  document.getElementById("plot-modal").classList.add("hidden");
});

document.getElementById("btn-run-bench").addEventListener("click", async () => {
  const btn = document.getElementById("btn-run-bench");
  btn.disabled = true;
  btn.textContent = "Exécution en cours...";
  try {
    const resp = await fetch("/api/benchmark/run", { method: "POST", body: "{}" });
    const data = await resp.json();
    if (resp.ok) {
      cachedSummaryData = data;
      renderBenchmark(data);
    } else {
      alert(data.error || "Erreur");
    }
  } finally {
    btn.disabled = false;
    btn.textContent = "Recalculer le Benchmark";
  }
});

// Challenge Tab
document.getElementById("btn-load-demo-chal").addEventListener("click", async () => {
  const resp = await fetch("/api/challenge/demo");
  const data = await resp.json();
  document.getElementById("chal-input").value = JSON.stringify(data.challenges, null, 2);
});

document.getElementById("chal-file-input").addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (ev) => {
    document.getElementById("chal-input").value = String(ev.target.result || "");
  };
  reader.readAsText(file, "utf-8");
});

function escHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

document.getElementById("btn-solve-chal").addEventListener("click", async () => {
  const raw = document.getElementById("chal-input").value.trim();
  const splitMode = document.getElementById("chal-split-mode").value;

  const btn = document.getElementById("btn-solve-chal");
  btn.disabled = true;
  btn.textContent = "Résolution en cours...";

  try {
    const resp = await fetch("/api/challenge/solve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_text: raw || null, split_mode: splitMode })
    });
    const data = await resp.json();
    if (!resp.ok) {
      alert(data.error || "Erreur");
      return;
    }

    lastChallengeResults = data.results || [];
    document.getElementById("chal-export-row").classList.remove("hidden");
    const sum = data.summary || {};
    document.getElementById("chal-summary-text").textContent =
      `${sum.total || lastChallengeResults.length} cryptogrammes traités · ` +
      `Fiables : ${sum.fiable ?? 0} · Modérés : ${sum.modere ?? 0} · Incertains : ${sum.incertain ?? 0} · ` +
      `Score moyen : ${sum.mean_score ?? "—"}/100 (${sum.total_elapsed_ms ?? "—"} ms)`;

    const grid = document.getElementById("chal-results-grid");
    grid.innerHTML = "";
    lastChallengeResults.forEach((r) => {
      const qClass = r.quality_status === "FIABLE" ? "badge" : (r.quality_status === "MODÉRÉ" ? "badge badge-warn" : "badge badge-err");
      const modeTag = r.indexing_mode && r.indexing_mode !== "letters_only"
        ? `<span class="chip">Mode: ${escHtml(r.indexing_mode)}</span>`
        : "";
      const altsHtml = (r.alternative_hypotheses || [])
        .map((a) => `<li><strong>${escHtml(a.cipher_family).toUpperCase()}</strong> (${escHtml(a.attack_name)}) — score ${a.linguistic_score}/100, clé <code>${escHtml(a.recovered_key)}</code></li>`)
        .join("");
      const reasonHtml = (r.reasoning || []).map((line) => `<li>${escHtml(line)}</li>`).join("");

      const card = document.createElement("div");
      card.className = "chal-card";
      card.innerHTML = `
        <div class="card-header" style="margin-bottom:0.25rem;">
          <h3>${escHtml(r.id)} — <span class="text-cobalt">${escHtml(r.final_cipher).toUpperCase()}</span></h3>
          <div class="preset-group">
            <span class="${qClass}">${escHtml(r.quality_status)}</span>
            <span class="badge">${Number(r.elapsed_ms).toFixed(1)} ms</span>
          </div>
        </div>
        <div class="chal-badges">
          <span class="chip">Langue: ${escHtml(r.detected_language).toUpperCase()}</span>
          <span class="chip">${r.alpha_length} lettres · ${r.punctuation_total ?? 0} ponct.</span>
          <span class="chip">IoC: ${r.global_ioc}</span>
          <span class="chip">Score: ${r.linguistic_score}/100</span>
          <span class="chip mono">Clé: ${escHtml(r.recovered_key)}</span>
          ${modeTag}
        </div>
        <pre class="plaintext-box" style="max-height:165px;">${escHtml(r.recovered_plaintext)}</pre>
        <div class="controls-row" style="margin-top:0.35rem; justify-content:space-between;">
          <button class="btn btn-sm chal-copy-btn" type="button">Copier</button>
        </div>
        <details class="chal-details">
          <summary>Détails statistiques &amp; hypothèses alternatives</summary>
          <ul>${reasonHtml}</ul>
          ${altsHtml ? `<p style="margin-top:0.35rem;"><strong>Hypothèses comparées :</strong></p><ul>${altsHtml}</ul>` : ""}
        </details>
      `;
      card.querySelector(".chal-copy-btn").addEventListener("click", () => {
        navigator.clipboard.writeText(r.recovered_plaintext || "");
      });
      grid.appendChild(card);
    });
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg> Résoudre le Challenge`;
  }
});

document.getElementById("btn-download-chal").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(lastChallengeResults, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "challenge_results.json";
  a.click();
  URL.revokeObjectURL(url);
});

document.getElementById("btn-download-chal-csv").addEventListener("click", () => {
  if (!lastChallengeResults.length) return;
  const cols = ["id", "detected_language", "final_cipher", "quality_status", "alpha_length", "punctuation_total", "indexing_mode", "global_ioc", "recovered_key", "linguistic_score", "elapsed_ms", "recovered_plaintext"];
  const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [cols.join(",")].concat(lastChallengeResults.map((r) => cols.map((c) => esc(r[c])).join(",")));
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "challenge_results.csv";
  a.click();
  URL.revokeObjectURL(url);
});
