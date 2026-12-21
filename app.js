async function loadDashboard() {
  const generatedEl = document.getElementById("generated-at");

  try {
    const response = await fetch("./output/dashboard.json", { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const data = await response.json();
    renderSummary(data);
    renderTopIps(data.top_ips || []);
    renderBars("countries-list", data.countries || [], "country");
    renderBars("timeline-list", data.timeline || [], "bucket");

    generatedEl.textContent = `Generated: ${data.generated_at || "unknown"}`;
  } catch (error) {
    generatedEl.textContent = `Failed to load dashboard.json (${error.message})`;
    generatedEl.classList.add("error");
  }
}

function renderSummary(data) {
  const summary = data.summary || {};
  document.getElementById("failed-attempts").textContent = summary.failed_attempts ?? 0;
  document.getElementById("unique-ips").textContent = summary.unique_ips ?? 0;
  document.getElementById("skipped-lines").textContent = summary.skipped_lines ?? 0;
}

function renderTopIps(rows) {
  const tbody = document.getElementById("top-ips-body");
  tbody.innerHTML = "";

  for (const row of rows) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><code>${escapeHtml(row.ip)}</code></td>
      <td>${row.attempts}</td>
      <td><span class="badge">${escapeHtml(row.classification)}</span></td>
      <td>${escapeHtml(row.country)}</td>
      <td>${escapeHtml(row.cache_status)}</td>
    `;
    tbody.appendChild(tr);
  }
}

function renderBars(elementId, items, labelKey) {
  const list = document.getElementById(elementId);
  list.innerHTML = "";

  const maxAttempts = Math.max(1, ...items.map((item) => item.attempts || 0));

  for (const item of items) {
    const widthPct = Math.round(((item.attempts || 0) / maxAttempts) * 100);
    const li = document.createElement("li");
    li.className = "bar-row";
    li.innerHTML = `
      <div class="bar-meta">
        <span>${escapeHtml(item[labelKey])}</span>
        <strong>${item.attempts}</strong>
      </div>
      <div class="bar-track">
        <div class="bar-fill" style="width: ${widthPct}%"></div>
      </div>
    `;
    list.appendChild(li);
  }
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

loadDashboard();