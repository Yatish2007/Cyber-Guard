const API_BASE = "https://cyber-guard-3dcc.onrender.com";
const $ = (id) => document.getElementById(id);

const titles = { analyzer: "Threat Analyzer", apk: "APK Link Scanner", awareness: "Cyber Awareness Hub", report: "Cybercrime Reporting Assistant" };
document.querySelectorAll(".nav").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll(".nav").forEach(x => x.classList.remove("active"));
  document.querySelectorAll(".page").forEach(x => x.classList.remove("active"));
  btn.classList.add("active");
  const page = btn.dataset.page;
  $("page-" + page).classList.add("active");
  $("page-title").textContent = titles[page];
}));

async function api(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 60000);
  try {
    const response = await fetch(API_BASE + path, {...options, signal: controller.signal});
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const messages = {429:'Request limit reached. Please try again later.', 503:'Service temporarily unavailable.', 404:'This backend endpoint is unavailable.', 413:'File is too large.'};
      throw new Error(messages[response.status] || (typeof data?.detail === 'string' ? data.detail : `Request failed (${response.status}).`));
    }
    if (!data || typeof data !== 'object') throw new Error('Unexpected server response.');
    return data;
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('Request timed out. Please try again.');
    if (e instanceof TypeError) throw new Error('Cannot connect to the backend. Check that FastAPI is running on port 8000.');
    throw e;
  } finally { clearTimeout(timer); }
}
function showError(target, message) {
  target.classList.remove('hidden','loading');
  target.classList.add('error');
  target.setAttribute('aria-busy','false');
  target.innerHTML = `<h3>Unable to complete request</h3><p>${escapeHtml(message)}</p>`;
}
function loading(target, message) {
  target.classList.remove('hidden','error');
  target.classList.add('loading');
  target.setAttribute('aria-busy','true');
  target.innerHTML = `<div class="scan-loader"><span class="spinner" aria-hidden="true"></span><div><b>${escapeHtml(message)}</b><p class="muted">Waiting for the server response…</p></div></div><div class="scan-track"></div>`;
}
function finish(target) { target.classList.remove('loading'); target.setAttribute('aria-busy','false'); }
function validURL(value) { try { const u = new URL(value); return ['http:','https:'].includes(u.protocol) && !!u.hostname && !u.username && !u.password; } catch { return false; } }
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function renderAnalysis(data, target) {

  const level = (data.risk_level || "Unknown").toLowerCase();

  const score = Math.max(
    0, Math.min(100, Number(data.score) || 0)
  );

  const colors = {
    high: "#ef4444",
    medium: "#facc15",
    low: "#22c55e",
    unknown: "#94a3b8"
  };

  const color = colors[level] || colors.unknown;

  const page = data.webpage_analysis;

  const list = (items, fallback) =>
    (Array.isArray(items) ? items : []).map(
      x => `<li>${escapeHtml(x)}</li>`
    ).join("") || `<li>${escapeHtml(fallback)}</li>`;

  target.classList.remove("hidden");

  target.innerHTML = `

    <h3>Analysis result</h3>

    <div class="risk ${escapeHtml(level)}">
      ${escapeHtml(
        level === "unknown"
          ? "Unknown / Unverified"
          : data.risk_level + " Risk"
      )} - ${score}/100
    </div>

    <div style="
      background:#253247;
      height:10px;
      border-radius:10px;
      overflow:hidden;
      margin:15px 0;
    ">
      <div style="
        width:${score}%;
        height:100%;
        background:${color};
        transition:width 0.5s;
      "></div>
    </div>

    <p>${escapeHtml(data.summary || "")}</p>

    <hr style="border:1px solid #253247;margin:20px 0;">

    <h3>Detected Threat Indicators</h3>

    <ul>
      ${list(data.flags, "No matching indicators found.")}
    </ul>

    ${Array.isArray(data.checks) ? `
      <hr style="border:1px solid #253247;margin:20px 0;">

      <h3>Analysis Sources</h3>

      <ul>
        <li>URL structure analysis</li>
        ${list(data.checks, "No additional checks reported.")}
      </ul>
    ` : ""}

    ${page ? `

      <hr style="border:1px solid #253247;margin:20px 0;">

      <h3>Webpage Content Analysis</h3>

      <div style="
        display:grid;
        grid-template-columns:repeat(auto-fit,minmax(130px,1fr));
        gap:12px;
        margin:15px 0;
      ">

        <div style="background:#172338;padding:15px;border-radius:10px;">
          <p>HTML Forms</p>
          <h2>${escapeHtml(page.content_analysis?.forms ?? "N/A")}</h2>
        </div>

        <div style="background:#172338;padding:15px;border-radius:10px;">
          <p>Password Fields</p>
          <h2>${escapeHtml(page.content_analysis?.password_fields ?? "N/A")}</h2>
        </div>

        <div style="background:#172338;padding:15px;border-radius:10px;">
          <p>Content Risk Score</p>
          <h2>${escapeHtml(page.content_analysis?.score ?? "N/A")}/100</h2>
        </div>

        <div style="background:#172338;padding:15px;border-radius:10px;">
          <p>Brand Risk Score</p>
          <h2>${escapeHtml(page.brand_analysis?.score ?? "N/A")}/100</h2>
        </div>

      </div>

      <h3>Brand Impersonation Analysis</h3>

      <ul>
        ${list(
          page.brand_analysis?.indicators,
          "No matching brand impersonation indicators detected."
        )}
      </ul>

      <h3>Webpage Findings</h3>

      <ul>
        ${list(
          page.content_analysis?.indicators,
          "No matching suspicious content indicators detected."
        )}
      </ul>

    ` : Array.isArray(data.checks) ? `

      <hr style="border:1px solid #253247;margin:20px 0;">

      <h3>Webpage Content Analysis</h3>

      <p style="color:#facc15;">
        Webpage content analysis unavailable or restricted.
        The result may rely on URL and reputation checks only.
      </p>

    ` : ""}

    <hr style="border:1px solid #253247;margin:20px 0;">

    <h3>Recommended Actions</h3>

    <ul>
      ${list(data.advice, "Exercise caution with unknown links.")}
    </ul>

    <p class="muted">
      ${escapeHtml(
        data.limitation || "Analysis is not proof of safety."
      )}
    </p>
  `;
}
$("analyze-btn").addEventListener("click", async () => {
  const text = $("threat-input").value.trim();
  if (!text) return showError($("analysis-result"), "Paste a message, URL or details first.");
  if ($("category").value === "url" && !validURL(text)) return showError($("analysis-result"), "Enter a complete HTTP or HTTPS URL.");
  loading($("analysis-result"), "Analyzing potential threats…");
  $("radar-panel").classList.add("running");
  $("scan-state").textContent = "Scanning target…";
  $("scan-detail").textContent = "Waiting for backend analysis";
  const visibleScan = new Promise(resolve => setTimeout(resolve, 1500));
  $("sample-btn").disabled = true;
  const btn = $("analyze-btn"); btn.disabled = true; btn.textContent = "Analyzing…";
  try {
    const data = await api("/api/analyze", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({text,category:$("category").value})});
    await visibleScan;
    renderAnalysis(data, $("analysis-result"));
    $("scan-state").textContent = "Analysis complete";
    $("scan-detail").textContent = "Backend response received. See findings below.";
  } catch(e) { await visibleScan; showError($("analysis-result"), e.message); $("scan-state").textContent = "Scan failed"; $("scan-detail").textContent = "Review the error below and retry."; }
  finally { $("radar-panel").classList.remove("running"); finish($("analysis-result")); $("sample-btn").disabled = false; btn.disabled = false; btn.textContent = "Analyze threat →"; }
});
$("sample-btn").addEventListener("click", () => {
  const samples = {
    phishing:"URGENT: Your bank account will be blocked today. Verify KYC immediately using this link: http://secure-bank-verify.example.invalid",
    url:"http://free-prize-winner.example.invalid/claim",
    arrest:"This is CBI. You are under digital arrest. Stay on this Skype video call and transfer money to an RBI safe account.",
    apk:"Install this APK from an unknown link to receive your loan approval. Enable accessibility permissions."
  };
  $("threat-input").value = samples[$("category").value];
});

document.querySelectorAll(".tab").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach(x=>x.classList.remove("active")); btn.classList.add("active");
  const link = btn.dataset.tab === "link";
  $("apk-link-pane").classList.toggle("hidden", !link); $("apk-upload-pane").classList.toggle("hidden", link);
  $("apk-result").classList.add("hidden");
}));
$("scan-link-btn").addEventListener("click", async () => {
  const url = $("apk-url").value.trim(); if (!validURL(url)) return showError($("apk-result"), "Enter a complete HTTP or HTTPS URL.");
  loading($("apk-result"), "Checking APK link…"); document.querySelectorAll(".tab").forEach(t=>t.disabled=true);
  const btn = $("scan-link-btn"); btn.disabled = true; btn.textContent = "Checking…";
  try {
    const d = await api("/api/scan-apk-link", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
    const t = $("apk-result"); t.classList.remove("hidden");
    t.innerHTML = `<h3>Link check</h3><div class="risk ${escapeHtml(String(d.risk_level || "unknown").toLowerCase())}">${escapeHtml(d.risk_level)} risk</div><p>${escapeHtml(d.summary)}</p><ul>${(Array.isArray(d.findings) ? d.findings : []).map(x=>`<li>${escapeHtml(x)}</li>`).join("")}</ul><p class="muted">${escapeHtml(d.limitation)}</p>`;
  } catch(e) { showError($("apk-result"),e.message); }
  finally { finish($("apk-result")); document.querySelectorAll(".tab").forEach(t=>t.disabled=false); btn.disabled=false; btn.textContent="Check link →"; }
});
$("scan-file-btn").addEventListener("click", async () => {
  const file = $("apk-file").files[0]; if (!file || !file.name.toLowerCase().endsWith(".apk")) return showError($("apk-result"), "Choose an APK file.");
  loading($("apk-result"), "Calculating file hash…"); document.querySelectorAll(".tab").forEach(t=>t.disabled=true);
  const form = new FormData(); form.append("file",file);
  const btn=$("scan-file-btn"); btn.disabled=true; btn.textContent="Calculating…";
  try {
    const d=await api("/api/scan-apk-file",{method:"POST",body:form});
    const t=$("apk-result"); t.classList.remove("hidden");
    t.innerHTML=`<h3>APK file details</h3><p><b>SHA-256:</b><br><code>${escapeHtml(d.sha256)}</code></p><p>${escapeHtml(d.summary)}</p><p class="muted">${escapeHtml(d.limitation)}</p>`;
  } catch(e){showError($("apk-result"),e.message);}
  finally{finish($("apk-result")); document.querySelectorAll(".tab").forEach(t=>t.disabled=false);btn.disabled=false;btn.textContent="Calculate file hash →";}
});
$("prepare-btn").addEventListener("click", async () => {
  const details=$("incident-details").value.trim(); if(!details) return showError($("complaint-result"), "Describe what happened first.");
  const btn=$("prepare-btn"); btn.disabled=true; loading($("complaint-result"), "Preparing complaint draft…");
  const payload={incident_type:$("incident-type").value,incident_date:$("incident-date").value,details,reference:$("incident-contact").value.trim()};
  try{
    const d=await api("/api/prepare-complaint",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const t=$("complaint-result");t.classList.remove("hidden");
    t.innerHTML=`<h3>Complaint draft</h3><pre style="white-space:pre-wrap;font:12px Inter;line-height:1.7">${escapeHtml(d.complaint)}</pre><div class="actions"><button class="btn secondary" id="copy-complaint">Copy draft</button><a class="btn primary" href="https://cybercrime.gov.in/" target="_blank" rel="noopener">Continue to official complaint registration ↗</a></div><p class="muted">Status: Draft only — NOT submitted. Copy the draft, verify your identity on the official portal, enter the details and submit there. Keep the official acknowledgment number. Never submit demo data.</p>`;
    $("copy-complaint").addEventListener("click",async()=>{try{await navigator.clipboard.writeText(d.complaint);$("copy-complaint").textContent="Copied";}catch{alert("Copy the draft manually from the text above.");}});
  }catch(e){showError($("complaint-result"),e.message);} finally {finish($("complaint-result"));btn.disabled=false;}
});
async function checkHealth(){ const s=$("api-status"); s.textContent="checking…"; s.dataset.state="checking"; try {await api("/health");s.textContent="connected";s.dataset.state="connected";} catch {s.textContent="offline";s.dataset.state="offline";} }
checkHealth(); $("health-retry").addEventListener("click",checkHealth);

$("apk-demo")?.addEventListener("click",()=>{$("apk-url").value="http://free-loan-update.example.invalid/install.apk";});
