import { Events } from "@wailsio/runtime";
import { ScanService } from "../bindings/github.com/AsimAJZ/hexhound";

interface FormatHypothesis {
  format: string;
  source: string;
}

interface Finding {
  kind: string;
  code: string;
  explanation: string;
  rule: string;
}

interface FileResult {
  path: string;
  size: number;
  hypotheses: FormatHypothesis[];
  findings: Finding[];
  status: string;
  status_reason?: string;
  rating: string;
}

interface SkippedEntry {
  path: string;
  reason: string;
}

interface ScanSummary {
  total_files: number;
  skipped_count: number;
  low_count: number;
  medium_count: number;
  high_count: number;
  critical_count: number;
  incomplete_count: number;
}

interface ScanResult {
  schema_version: string;
  target: string;
  started_at: string;
  duration_ms: number;
  files: FileResult[];
  skipped: SkippedEntry[];
  overall_rating: string;
  incomplete_count: number;
  summary: ScanSummary;
}

type FilterMode = "all" | "high" | "medium" | "low" | "incomplete" | "skipped";
type SortOrder = "none" | "desc" | "asc";

const RATING_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

let currentScan: ScanResult | null = null;
let selectedFilePath: string | null = null;
let activeFilter: FilterMode = "all";
let ratingSort: SortOrder = "none";
let searchQuery = "";

// DOM elements
const targetPathEl = document.getElementById("target-path") as HTMLSpanElement;
const btnScanFolder = document.getElementById("btn-scan-folder") as HTMLButtonElement;
const btnScanFile = document.getElementById("btn-scan-file") as HTMLButtonElement;
const btnRatingHelp = document.getElementById("btn-rating-help") as HTMLButtonElement;
const btnFooterGuide = document.getElementById("btn-footer-guide") as HTMLButtonElement;
const btnCloseGuide = document.getElementById("btn-close-guide") as HTMLButtonElement;
const guideModal = document.getElementById("guide-modal") as HTMLDivElement;

const kpiOverallBadge = document.getElementById("kpi-overall-badge") as HTMLSpanElement;
const kpiTotal = document.getElementById("kpi-total") as HTMLSpanElement;
const kpiHigh = document.getElementById("kpi-high") as HTMLSpanElement;
const kpiMedium = document.getElementById("kpi-medium") as HTMLSpanElement;
const kpiLow = document.getElementById("kpi-low") as HTMLSpanElement;
const kpiSkipped = document.getElementById("kpi-skipped") as HTMLSpanElement;
const kpiIncomplete = document.getElementById("kpi-incomplete") as HTMLSpanElement;
const kpiDuration = document.getElementById("kpi-duration") as HTMLSpanElement;

const leftPanelTitle = document.getElementById("left-panel-title") as HTMLSpanElement;
const activeFilterChip = document.getElementById("active-filter-chip") as HTMLSpanElement;
const searchInput = document.getElementById("search-input") as HTMLInputElement;
const sortRatingBtn = document.getElementById("sort-rating-btn") as HTMLButtonElement;
const sortRatingIndicator = document.getElementById("sort-rating-indicator") as HTMLSpanElement;
const fileTbody = document.getElementById("file-tbody") as HTMLTableSectionElement;
const inspectorBody = document.getElementById("inspector-body") as HTMLDivElement;
const statusText = document.getElementById("status-text") as HTMLDivElement;
const kpiFilterButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".kpi-clickable"));

function escapeHtml(raw: string): string {
  const amp = "&";
  return raw
    .replaceAll("&", `${amp}amp;`)
    .replaceAll("<", `${amp}lt;`)
    .replaceAll(">", `${amp}gt;`)
    .replaceAll('"', `${amp}quot;`)
    .replaceAll("'", `${amp}#39;`);
}

function formatBytes(bytes: number): string {
  return `${bytes.toLocaleString()} bytes`;
}

function displayRelPath(fullPath: string, target: string): string {
  const normFull = fullPath.replaceAll("/", "\\");
  const normTarget = target.replaceAll("/", "\\").replace(/\\+$/, "");
  if (normFull.toLowerCase().startsWith((normTarget + "\\").toLowerCase())) {
    return normFull.slice(normTarget.length + 1);
  }
  return fullPath;
}

function extLabel(path: string): string {
  const base = path.split(/[\\/]/).pop() ?? "";
  const dot = base.lastIndexOf(".");
  if (dot <= 0 || dot === base.length - 1) {
    return "BIN";
  }
  return base.slice(dot + 1, dot + 5).toUpperCase();
}

function setBusy(busy: boolean, message?: string): void {
  btnScanFolder.disabled = busy;
  btnScanFile.disabled = busy;
  if (message) {
    statusText.textContent = message;
  }
}

function applyScanResult(res: ScanResult): void {
  currentScan = res;
  activeFilter = "all";
  ratingSort = "none";
  searchQuery = "";
  searchInput.value = "";

  // Auto-select the highest-interest file (most findings or highest rating)
  if (res.files.length > 0) {
    const interesting = [...res.files].sort((a, b) => {
      const diff = (RATING_RANK[b.rating] ?? 0) - (RATING_RANK[a.rating] ?? 0);
      if (diff !== 0) return diff;
      return b.findings.length - a.findings.length;
    });
    selectedFilePath = interesting[0].path;
  } else {
    selectedFilePath = null;
  }

  renderAll();
}

function renderAll(): void {
  renderSummary();
  renderSortIndicator();
  renderTable();
  renderInspector();
}

function setKpiCount(el: HTMLSpanElement, count: number, accentClass: string): void {
  el.textContent = String(count);
  el.className = "kpi-value";
  if (count === 0) {
    el.classList.add("muted-zero");
  } else if (accentClass) {
    el.classList.add(accentClass);
  }
}

function renderSummary(): void {
  if (!currentScan) {
    return;
  }

  targetPathEl.textContent = currentScan.target;
  targetPathEl.classList.remove("placeholder");

  const rating = currentScan.overall_rating.toLowerCase();
  kpiOverallBadge.textContent = rating.toUpperCase();
  kpiOverallBadge.className = `rating-pill rating-${rating}`;

  const s = currentScan.summary;
  setKpiCount(kpiTotal, s.total_files, "");
  setKpiCount(kpiHigh, s.high_count + s.critical_count, "accent-high");
  setKpiCount(kpiMedium, s.medium_count, "accent-medium");
  setKpiCount(kpiLow, s.low_count, "accent-low");
  setKpiCount(kpiSkipped, s.skipped_count, "accent-medium");
  setKpiCount(kpiIncomplete, s.incomplete_count, "accent-inc");
  kpiDuration.textContent = `${currentScan.duration_ms}ms`;

  for (const btn of kpiFilterButtons) {
    btn.classList.toggle("active-filter", btn.dataset.filter === activeFilter);
  }

  if (activeFilter === "all") {
    activeFilterChip.classList.add("hidden");
  } else {
    activeFilterChip.textContent = `Filter: ${activeFilter.toUpperCase()} ✕`;
    activeFilterChip.classList.remove("hidden");
  }

  statusText.textContent = `Scan complete • ${s.total_files} file(s) analyzed in ${currentScan.duration_ms}ms • HexHound Engine v0.1.0`;
}

function renderSortIndicator(): void {
  sortRatingBtn.classList.toggle("sort-active", ratingSort !== "none");
  if (ratingSort === "desc") {
    sortRatingIndicator.textContent = "▼";
  } else if (ratingSort === "asc") {
    sortRatingIndicator.textContent = "▲";
  } else {
    sortRatingIndicator.textContent = "⇅";
  }
}

function getVisibleFiles(): FileResult[] {
  if (!currentScan) return [];
  const q = searchQuery.trim().toLowerCase();

  const filtered = currentScan.files.filter((f) => {
    if (activeFilter === "high" && f.rating !== "high" && f.rating !== "critical") return false;
    if (activeFilter === "medium" && f.rating !== "medium") return false;
    if (activeFilter === "low" && f.rating !== "low") return false;
    if (activeFilter === "incomplete" && f.status !== "incomplete") return false;

    if (!q) return true;
    if (f.path.toLowerCase().includes(q)) return true;
    if (f.rating.toLowerCase().includes(q)) return true;
    if (f.hypotheses.some((h) => `${h.format}(${h.source})`.toLowerCase().includes(q))) return true;
    if (f.findings.some((fd) => fd.code.toLowerCase().includes(q) || fd.explanation.toLowerCase().includes(q))) {
      return true;
    }
    return false;
  });

  if (ratingSort === "none") {
    return filtered;
  }

  const dir = ratingSort === "desc" ? -1 : 1;
  return [...filtered].sort((a, b) => {
    const rankDiff = (RATING_RANK[a.rating] ?? 0) - (RATING_RANK[b.rating] ?? 0);
    if (rankDiff !== 0) return rankDiff * dir;
    const findingDiff = a.findings.length - b.findings.length;
    if (findingDiff !== 0) return findingDiff * dir;
    return a.path.localeCompare(b.path);
  });
}

function renderTable(): void {
  if (!currentScan) return;

  if (activeFilter === "skipped") {
    const q = searchQuery.trim().toLowerCase();
    const skipped = currentScan.skipped.filter(
      (s) => !q || s.path.toLowerCase().includes(q) || s.reason.toLowerCase().includes(q)
    );
    leftPanelTitle.textContent = `SKIPPED ENTRIES (${skipped.length})`;

    if (skipped.length === 0) {
      fileTbody.innerHTML = `<tr class="empty-row"><td colspan="4"><div class="empty-state"><p class="empty-title">No skipped entries</p><p class="empty-sub">Every regular file in this target was reached.</p></div></td></tr>`;
      return;
    }

    fileTbody.innerHTML = skipped
      .map(
        (s) => `
      <tr class="empty-row">
        <td class="cell-path">${escapeHtml(displayRelPath(s.path, currentScan!.target))}</td>
        <td colspan="3" style="color: var(--text-secondary);">${escapeHtml(s.reason)}</td>
      </tr>`
      )
      .join("");
    return;
  }

  const files = getVisibleFiles();
  leftPanelTitle.textContent = `SCANNED FILES (${files.length})`;

  if (files.length === 0) {
    fileTbody.innerHTML = `<tr class="empty-row"><td colspan="4"><div class="empty-state"><p class="empty-title">No matching files</p><p class="empty-sub">Try clearing your search query or selecting a different summary card.</p></div></td></tr>`;
    return;
  }

  fileTbody.innerHTML = files
    .map((f) => {
      const isSelected = f.path === selectedFilePath;
      const rel = displayRelPath(f.path, currentScan!.target);
      const hypsHtml =
        f.hypotheses.length === 0
          ? `<span class="hyp-pill hyp-none">none</span>`
          : f.hypotheses
              .map((h) => `<span class="hyp-pill">${escapeHtml(h.format)}(${escapeHtml(h.source)})</span>`)
              .join("");

      const statusTag =
        f.status === "incomplete"
          ? ` <span class="status-pill status-incomplete" title="${escapeHtml(f.status_reason ?? "")}">INC</span>`
          : "";

      const findingsHtml =
        f.findings.length === 0
          ? `<span class="findings-none">—</span>`
          : `<span class="findings-pill ${f.rating === "high" || f.rating === "critical" ? "findings-high" : ""}">${f.findings.length} indicator${f.findings.length === 1 ? "" : "s"}</span>`;

      return `
        <tr data-path="${escapeHtml(f.path)}" class="${isSelected ? "selected" : ""}">
          <td class="cell-path">${escapeHtml(rel)}</td>
          <td><div class="hyp-list">${hypsHtml}</div></td>
          <td><span class="rating-pill rating-${escapeHtml(f.rating)}">${escapeHtml(f.rating)}</span>${statusTag}</td>
          <td>${findingsHtml}</td>
        </tr>
      `;
    })
    .join("");
}

function renderInspector(): void {
  if (!currentScan || !selectedFilePath) {
    inspectorBody.innerHTML = `
      <div class="empty-state">
        <p class="empty-title">Select a file to inspect</p>
        <p class="empty-sub">Click any row on the left to view its detected format hypotheses, analysis status, and static findings.</p>
      </div>`;
    return;
  }

  const file = currentScan.files.find((f) => f.path === selectedFilePath);
  if (!file) {
    return;
  }

  const rel = displayRelPath(file.path, currentScan.target);
  const hypsText =
    file.hypotheses.length === 0
      ? `<span class="hyp-pill hyp-none">none</span>`
      : file.hypotheses
          .map((h) => `<span class="hyp-pill">${escapeHtml(h.format)}(${escapeHtml(h.source)})</span>`)
          .join("");

  const incompleteHtml =
    file.status === "incomplete"
      ? `<div class="incomplete-banner"><strong>Incomplete Analysis:</strong> ${escapeHtml(file.status_reason || "Stopped early due to a policy cap or I/O error.")}</div>`
      : "";

  const findingsHtml =
    file.findings.length === 0
      ? `<div class="zero-findings-box"><strong>Findings:</strong> none under current in-scope methods (empty findings do not prove absence of risk).</div>`
      : file.findings
          .map((fd) => {
            const highClass = file.rating === "high" || file.rating === "critical" ? "severity-high" : "";
            return `
              <article class="finding-card ${highClass}">
                <div class="finding-tags">
                  <span class="finding-tag">${escapeHtml(fd.kind)}</span>
                  <span class="finding-tag">${escapeHtml(fd.rule)}</span>
                  <span class="finding-tag">${escapeHtml(fd.code)}</span>
                </div>
                <p class="finding-explanation">${escapeHtml(fd.explanation)}</p>
              </article>
            `;
          })
          .join("");

  inspectorBody.innerHTML = `
    <div class="inspector-file-head">
      <div class="ext-badge">${escapeHtml(extLabel(file.path))}</div>
      <div>
        <div class="inspector-path">${escapeHtml(rel)}</div>
        <div class="inspector-meta">
          <span>${formatBytes(file.size)}</span>
          <span>•</span>
          <span>Status: <strong>${escapeHtml(file.status)}</strong></span>
          <span>•</span>
          <span class="rating-pill rating-${escapeHtml(file.rating)}">${escapeHtml(file.rating)}</span>
        </div>
      </div>
    </div>

    <div>
      <div class="kpi-label" style="margin-bottom: 6px;">FORMAT HYPOTHESES</div>
      <div class="hyp-list">${hypsText}</div>
    </div>

    ${incompleteHtml}

    <div style="display: flex; flex-direction: column; gap: 10px;">
      <div class="kpi-label">FINDINGS (${file.findings.length})</div>
      ${findingsHtml}
    </div>
  `;
}

async function runScan(target: string): Promise<void> {
  setBusy(true, `Scanning ${target}...`);
  try {
    const res = (await ScanService.ScanTarget(target)) as ScanResult;
    applyScanResult(res);
  } catch (err) {
    statusText.textContent = `Scan failed: ${err}`;
  } finally {
    setBusy(false);
  }
}

// Event Listeners
btnScanFolder.addEventListener("click", async () => {
  try {
    const folder = await ScanService.PickFolder();
    if (folder) {
      await runScan(folder);
    }
  } catch (err) {
    statusText.textContent = `Folder dialog error: ${err}`;
  }
});

btnScanFile.addEventListener("click", async () => {
  try {
    const file = await ScanService.PickFile();
    if (file) {
      await runScan(file);
    }
  } catch (err) {
    statusText.textContent = `File dialog error: ${err}`;
  }
});


searchInput.addEventListener("input", () => {
  searchQuery = searchInput.value;
  renderTable();
});

sortRatingBtn.addEventListener("click", () => {
  if (ratingSort === "none") {
    ratingSort = "desc"; // High -> Medium -> Low
  } else if (ratingSort === "desc") {
    ratingSort = "asc"; // Low -> Medium -> High
  } else {
    ratingSort = "none"; // Original order
  }
  renderSortIndicator();
  renderTable();
});

for (const btn of kpiFilterButtons) {
  btn.addEventListener("click", () => {
    const targetFilter = (btn.dataset.filter as FilterMode) ?? "all";
    activeFilter = activeFilter === targetFilter && targetFilter !== "all" ? "all" : targetFilter;
    renderSummary();
    renderTable();
  });
}

activeFilterChip.addEventListener("click", () => {
  activeFilter = "all";
  renderSummary();
  renderTable();
});

fileTbody.addEventListener("click", (e) => {
  const row = (e.target as HTMLElement).closest("tr[data-path]") as HTMLTableRowElement | null;
  if (!row) return;
  selectedFilePath = row.dataset.path ?? null;
  renderTable();
  renderInspector();
});

function openGuide(): void {
  guideModal.classList.remove("hidden");
}

function closeGuide(): void {
  guideModal.classList.add("hidden");
}

btnRatingHelp.addEventListener("click", openGuide);
btnFooterGuide.addEventListener("click", openGuide);
btnCloseGuide.addEventListener("click", closeGuide);
guideModal.addEventListener("click", (e) => {
  if (e.target === guideModal) closeGuide();
});
window.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeGuide();
});

Events.On("scan:progress", (ev: { data: { done: number; path: string } }) => {
  if (ev?.data) {
    statusText.textContent = `Scanning (${ev.data.done} done): ${ev.data.path}`;
  }
});