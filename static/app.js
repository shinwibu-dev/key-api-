(() => {
  "use strict";

  const AUTH_DEFAULT_NAMES = {
    bearer: "Authorization",
    "x-api-key": "x-api-key",
    header: "X-API-Key",
    query: "key",
  };

  const STATUS_META = {
    ok_quota: { label: "Có Quota", badgeClass: "badge-success" },
    ok_models_only: { label: "Chỉ có Model", badgeClass: "badge-info" },
    unauthorized: { label: "Unauthorized (401)", badgeClass: "badge-danger" },
    forbidden: { label: "Forbidden (403)", badgeClass: "badge-warning" },
    error: { label: "Lỗi", badgeClass: "badge-danger" },
    unchecked: { label: "Chưa kiểm tra", badgeClass: "badge-muted" },
  };

  const state = {
    keys: [],
    vault: {
      key_fingerprint: "—",
      vault_file: "",
      total_count: 0,
      persisted_count: 0,
      ram_count: 0,
      locked_count: 0,
    },
    selectedIds: new Set(),
    checkingIds: new Set(),
    isBatchRunning: false,
    searchQuery: "",
    statusFilter: "all",
    persistFilter: "all",
    // Server-side pagination: the table shows one page at a time, so a vault with
    // hundreds of keys stays responsive and keys past page 1 are not invisible.
    family: "all",
    families: [],
    page: 1,
    pageSize: 25,
    pagination: { page: 1, page_size: 25, total: 0, total_pages: 1, has_prev: false, has_next: false },
    summary: null,
    totalKeys: 0,
    insights: null,
    insightsDays: 120,
    inspector: {
      open: false,
      mode: null, // "saved" | "quick"
      keyId: null,
      cachedRecord: null, // survives page changes so the drawer keeps its data
      modelFilter: "",
      activeTab: "traces", // "traces" | "json"
    },
    quickSession: null, // { label, base_url, api_key, provider, custom_config, masked_key, result }
    bulkAddedIds: [],
    confirmAction: null,
    lastAuthMode: "bearer",
  };

  const dom = {};

  function cacheDom() {
    const ids = [
      "vaultStatusPill",
      "vaultFingerprint",
      "vaultPersistedCount",
      "vaultRamCount",
      "vaultLockedBadge",
      "btnCheckAll",
      "btnCheckSelected",
      "selectedCountBadge",
      "btnOpenBulkImport",
      "btnExportCsv",
      "btnExportJson",
      "btnBackupVault",
      "btnOpenRestoreVault",
      "btnRefreshKeys",
      "kpiTotalKeys",
      "kpiTotalSub",
      "kpiQuotaKeys",
      "kpiQuotaSub",
      "kpiModelsOnlyKeys",
      "kpiModelsOnlySub",
      "kpiErrorKeys",
      "kpiErrorSub",
      "kpiBalancesList",
      "kpiBalancesSub",
      "presetChips",
      "keyForm",
      "inputBaseUrl",
      "inputApiKey",
      "btnToggleApiKey",
      "iconEyeOpen",
      "iconEyeClosed",
      "inputLabel",
      "selectProvider",
      "btnToggleCustomConfig",
      "customConfigPanel",
      "inputQuotaUrl",
      "selectAuthMode",
      "inputAuthName",
      "inputTotalPath",
      "inputUsedPath",
      "inputRemainingPath",
      "inputCurrencyPath",
      "inputUnitDivisor",
      "selectCustomMethod",
      "togglePersist",
      "persistModeTitle",
      "persistModeDesc",
      "formErrorAlert",
      "btnQuickCheck",
      "btnSaveAndCheck",
      "quickResultBanner",
      "quickResultSummary",
      "btnOpenQuickInspector",
      "batchBanner",
      "batchBannerTitle",
      "batchBannerSummary",
      "batchSkippedList",
      "btnCloseBatchBanner",
      "tableSummaryText",
      "inputSearch",
      "selectStatusFilter",
      "selectPersistFilter",
      "btnClearFilters",
      "familyTabs",
      "keysPager",
      "pagerInfo",
      "pagerPages",
      "selectPageSize",
      "btnFirstPage",
      "btnPrevPage",
      "btnNextPage",
      "btnLastPage",
      "insightsRange",
      "insightsSubtitle",
      "insightRingWrap",
      "insightRingLegend",
      "insightTokenRingWrap",
      "insightTokenLegend",
      "insightEstimates",
      "insightHeatmap",
      "insightHeatmapSummary",
      "checkboxSelectAll",
      "keysTableBody",
      "keysEmptyState",
      "inspectorBackdrop",
      "inspectorDrawer",
      "inspectorTitle",
      "inspectorSubtitle",
      "inspectorStatusBadge",
      "inspectorMetaRow",
      "btnInspectorSaveQuick",
      "btnInspectorRecheck",
      "btnCloseInspector",
      "inspectorQuotaBody",
      "inspectorRateLimitBody",
      "btnInspectorProbe",
      "inputModelFilter",
      "inspectorModelCount",
      "btnCopyAllModels",
      "inspectorModelsList",
      "tabBtnTraces",
      "tabBtnJson",
      "inspectorTracesCount",
      "inspectorTracesPane",
      "inspectorJsonPane",
      "inspectorRawJson",
      "btnCopyFullJson",
      "bulkModalBackdrop",
      "btnCloseBulkModal",
      "btnCancelBulkModal",
      "bulkForm",
      "bulkText",
      "bulkDefaultBaseUrl",
      "bulkDefaultProvider",
      "bulkPersist",
      "bulkErrorAlert",
      "btnSubmitBulk",
      "bulkResultPanel",
      "bulkResultSummary",
      "bulkSkippedSection",
      "bulkSkippedBody",
      "btnCheckBulkAdded",
      "restoreModalBackdrop",
      "btnCloseRestoreModal",
      "btnCancelRestoreModal",
      "restoreForm",
      "restoreFileInput",
      "restoreFilePreview",
      "restoreJsonText",
      "restoreErrorAlert",
      "btnSubmitRestore",
      "restoreResultPanel",
      "restoreResultSummary",
      "restoreWarningBox",
      "confirmModalBackdrop",
      "confirmModalTitle",
      "confirmModalMessage",
      "confirmModalWarning",
      "probeModelGroup",
      "probeModelSelect",
      "probeModelCustomInput",
      "btnCloseConfirmModal",
      "btnCancelConfirm",
      "btnProceedConfirm",
      "toastContainer",
    ];
    for (const id of ids) {
      dom[id] = document.getElementById(id);
    }
  }

  // ---------- Security & Formatting Utilities ----------

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;")
      .replace(/`/g, "&#96;");
  }

  function formatNumber(value, maxDecimals = 4) {
    if (typeof value !== "number" || !Number.isFinite(value)) return "—";
    const abs = Math.abs(value);
    let decimals = maxDecimals;
    if (abs >= 100) decimals = Math.min(maxDecimals, 2);
    else if (abs >= 1) decimals = Math.min(maxDecimals, 3);
    const rounded = Number(value.toFixed(decimals));
    const safeVal = Object.is(rounded, -0) ? 0 : rounded;
    return safeVal.toLocaleString("en-US", {
      minimumFractionDigits: 0,
      maximumFractionDigits: decimals,
    });
  }

  function formatCompactTokens(value) {
    if (typeof value !== "number" || !Number.isFinite(value)) return "—";
    const abs = Math.abs(value);
    const trim = (num, dec) => {
      const s = num.toFixed(dec).replace(/\.?0+$/, "");
      return s === "-0" ? "0" : s;
    };
    if (abs >= 1e9) return `${trim(value / 1e9, 2)}B`;
    if (abs >= 1e6) return `${trim(value / 1e6, 2)}M`;
    if (abs >= 1e4) return `${trim(value / 1e3, 1)}K`;
    return formatNumber(value, 2);
  }

  function formatAmount(value, currency = "") {
    const cur = (currency || "").trim();
    const maxDec = cur.toLowerCase() === "tokens" ? 2 : 4;
    const num = formatNumber(value, maxDec);
    if (num === "—") return "—";
    return cur ? `${num} ${cur}` : num;
  }

  function formatDateTime(isoString) {
    if (!isoString) return "—";
    const dt = new Date(isoString);
    if (Number.isNaN(dt.getTime())) return String(isoString);
    return dt.toLocaleString("vi-VN", {
      hour12: false,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function getStatusMeta(status) {
    return STATUS_META[status] || STATUS_META.unchecked;
  }

  function setButtonLoading(button, loading) {
    if (!button) return;
    button.disabled = Boolean(loading);
    button.classList.toggle("is-loading", Boolean(loading));
    const spinner = button.querySelector(".btn-spinner");
    if (spinner) {
      spinner.classList.toggle("hidden", !loading);
    }
  }

  function showAlert(el, message) {
    if (!el) return;
    if (!message) {
      el.textContent = "";
      el.classList.add("hidden");
      return;
    }
    el.textContent = message;
    el.classList.remove("hidden");
  }

  function showToast(message, variant = "info", durationMs = 4200) {
    const toast = document.createElement("div");
    toast.className = `toast toast-${variant}`;

    const textSpan = document.createElement("span");
    textSpan.textContent = message;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn-close";
    closeBtn.setAttribute("aria-label", "Đóng thông báo");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => toast.remove());

    toast.appendChild(textSpan);
    toast.appendChild(closeBtn);
    dom.toastContainer.appendChild(toast);

    window.setTimeout(() => {
      if (toast.isConnected) toast.remove();
    }, durationMs);
  }

  async function copyToClipboard(text, successMsg = "Đã sao chép vào clipboard") {
    const value = String(text ?? "");
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        throw new Error("Clipboard API unavailable");
      }
      showToast(successMsg, "success", 2400);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        showToast(successMsg, "success", 2400);
      } catch {
        showToast("Không thể sao chép tự động, vui lòng copy thủ công", "warning");
      } finally {
        ta.remove();
      }
    }
  }

  // ---------- HTTP Helpers ----------

  function extractErrorMessage(status, payload, fallbackText) {
    if (payload && typeof payload === "object") {
      if (typeof payload.detail === "string") return payload.detail;
      if (Array.isArray(payload.detail)) {
        return payload.detail
          .map((item) => {
            if (!item || typeof item !== "object") return String(item);
            const loc = Array.isArray(item.loc) ? item.loc.slice(1).join(".") : "";
            return loc ? `${loc}: ${item.msg || "Không hợp lệ"}` : (item.msg || JSON.stringify(item));
          })
          .join("; ");
      }
      if (typeof payload.message === "string") return payload.message;
      if (typeof payload.error === "string") return payload.error;
    }
    if (fallbackText) return fallbackText;
    return `HTTP ${status}`;
  }

  async function apiJson(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body !== undefined && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(url, { ...options, headers });
    const contentType = res.headers.get("content-type") || "";
    let data = null;
    let rawText = "";

    if (contentType.includes("application/json")) {
      rawText = await res.text();
      if (rawText) {
        try {
          data = JSON.parse(rawText);
        } catch {
          data = null;
        }
      }
    } else {
      rawText = await res.text();
      try {
        data = rawText ? JSON.parse(rawText) : null;
      } catch {
        data = null;
      }
    }

    if (!res.ok) {
      throw new Error(extractErrorMessage(res.status, data, rawText || res.statusText));
    }
    return data;
  }

  function parseFilenameFromHeader(disposition, fallbackName) {
    if (!disposition) return fallbackName;
    const utf8Match = /filename\*=UTF-8''([^;\n]+)/i.exec(disposition);
    if (utf8Match && utf8Match[1]) {
      try {
        return decodeURIComponent(utf8Match[1].trim().replace(/['"]/g, ""));
      } catch {
        return utf8Match[1].trim().replace(/['"]/g, "");
      }
    }
    const asciiMatch = /filename="?([^";\n]+)"?/i.exec(disposition);
    if (asciiMatch && asciiMatch[1]) {
      return asciiMatch[1].trim();
    }
    return fallbackName;
  }

  async function downloadEndpoint(url, fallbackFilename, buttonEl) {
    setButtonLoading(buttonEl, true);
    try {
      const res = await fetch(url);
      if (!res.ok) {
        let payload = null;
        const text = await res.text();
        try {
          payload = text ? JSON.parse(text) : null;
        } catch {
          payload = null;
        }
        throw new Error(extractErrorMessage(res.status, payload, text || res.statusText));
      }
      const blob = await res.blob();
      const filename = parseFilenameFromHeader(
        res.headers.get("content-disposition"),
        fallbackFilename
      );
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
      showToast(`Đã tải xuống ${filename}`, "success");
    } catch (err) {
      showToast(`Tải xuống thất bại: ${err.message}`, "danger", 5500);
    } finally {
      setButtonLoading(buttonEl, false);
    }
  }

  // ---------- Data Loading & Filtering ----------

  async function loadKeys({ silent = false } = {}) {
    try {
      const params = new URLSearchParams({
        page: String(state.page),
        page_size: String(state.pageSize),
        status: state.statusFilter,
        persist: state.persistFilter,
      });
      if (state.family && state.family !== "all") params.set("family", state.family);
      if (state.searchQuery.trim()) params.set("q", state.searchQuery.trim());

      const data = await apiJson(`/api/keys?${params.toString()}`);
      state.keys = Array.isArray(data?.keys) ? data.keys : [];
      state.vault = data?.vault || {
        key_fingerprint: "—",
        vault_file: "",
        total_count: state.keys.length,
        persisted_count: state.keys.filter((k) => k.persist).length,
        ram_count: state.keys.filter((k) => !k.persist).length,
        locked_count: state.keys.filter((k) => k.locked).length,
      };
      state.families = Array.isArray(data?.families) ? data.families : [];
      state.pagination = data?.pagination || state.pagination;
      state.summary = data?.summary || null;
      state.totalKeys = Number(data?.total_keys ?? state.keys.length);
      state.page = Number(state.pagination.page) || 1;

      const existingIds = new Set(state.keys.map((k) => k.id));
      for (const id of Array.from(state.selectedIds)) {
        if (!existingIds.has(id)) {
          state.selectedIds.delete(id);
        }
      }

      renderAll();
      if (state.inspector.open && state.inspector.mode === "saved") {
        const current = getInspectedRecord();
        if (current) {
          renderInspector();
        } else {
          closeInspector();
        }
      }
    } catch (err) {
      if (!silent) {
        showToast(`Không tải được danh sách key: ${err.message}`, "danger", 5500);
      }
      dom.tableSummaryText.textContent = `Lỗi tải dữ liệu: ${err.message}`;
    }
  }

  async function loadInsights({ silent = false } = {}) {
    try {
      const params = new URLSearchParams({ days: String(state.insightsDays) });
      if (state.family && state.family !== "all") params.set("family", state.family);
      const data = await apiJson(`/api/insights?${params.toString()}`);
      state.insights = data;
      renderInsights();
    } catch (err) {
      if (!silent) {
        showToast(`Không tải được tổng quan: ${err.message}`, "danger", 5500);
      }
    }
  }

  // The server already filtered and paginated; the client only mirrors the
  // current page so selection helpers stay cheap.
  function getVisibleKeys() {
    return state.keys;
  }

  // ---------- Rendering ----------

  function renderAll() {
    renderVaultPill();
    renderKpis();
    renderFamilyTabs();
    renderKeysTable();
    renderPager();
    updateSelectionControls();
    applyDeferredStyles();
  }

  function renderVaultPill() {
    const v = state.vault || {};
    dom.vaultFingerprint.textContent = v.key_fingerprint || "—";
    dom.vaultPersistedCount.textContent = String(v.persisted_count ?? 0);
    dom.vaultRamCount.textContent = String(v.ram_count ?? 0);

    const lockedCount = Number(v.locked_count ?? 0);
    if (lockedCount > 0) {
      dom.vaultLockedBadge.textContent = `Bị khóa: ${lockedCount}`;
      dom.vaultLockedBadge.classList.remove("hidden");
    } else {
      dom.vaultLockedBadge.classList.add("hidden");
    }

    if (v.vault_file) {
      dom.vaultStatusPill.title = `Vault file: ${v.vault_file} (FP: ${v.key_fingerprint || "—"})`;
    }
  }

  function computeRemainingForSummary(quota) {
    if (!quota || quota.unlimited) return null;
    if (typeof quota.remaining === "number" && Number.isFinite(quota.remaining)) {
      return quota.remaining;
    }
    if (
      typeof quota.total === "number" &&
      Number.isFinite(quota.total) &&
      typeof quota.used === "number" &&
      Number.isFinite(quota.used)
    ) {
      return Math.max(0, quota.total - quota.used);
    }
    return null;
  }

  function renderKpis() {
    // Prefer the server-side summary: it covers the whole family scope, not just
    // the page currently rendered in the table.
    const summary = state.summary;
    const keys = state.keys;

    let total;
    let quotaCount;
    let modelsOnlyCount;
    let errorCount;
    let unauthCount;
    let forbiddenCount;
    let otherErrCount;
    let uncheckedCount;
    let unlimitedCount;
    const currencyTotals = new Map();

    if (summary) {
      total = Number(summary.total ?? 0);
      quotaCount = Number(summary.ok_quota ?? 0);
      modelsOnlyCount = Number(summary.ok_models_only ?? 0);
      unauthCount = Number(summary.unauthorized ?? 0);
      forbiddenCount = Number(summary.forbidden ?? 0);
      otherErrCount = Number(summary.error ?? 0);
      errorCount = unauthCount + forbiddenCount + otherErrCount;
      uncheckedCount = Number(summary.unchecked ?? 0);
      unlimitedCount = Number(summary.unlimited ?? 0);
      for (const entry of summary.balances || []) {
        const cur = String(entry.currency || "N/A").trim().toUpperCase() || "N/A";
        currencyTotals.set(cur, (currencyTotals.get(cur) || 0) + Number(entry.remaining || 0));
      }
    } else {
      total = keys.length;
      quotaCount = 0;
      modelsOnlyCount = 0;
      errorCount = 0;
      unauthCount = 0;
      forbiddenCount = 0;
      otherErrCount = 0;
      uncheckedCount = 0;
      unlimitedCount = 0;

      for (const rec of keys) {
        const res = rec.last_result;
        if (!res) {
          uncheckedCount += 1;
          continue;
        }
        if (res.status === "ok_quota") {
          quotaCount += 1;
        } else if (res.status === "ok_models_only") {
          modelsOnlyCount += 1;
        } else if (res.status === "unauthorized") {
          errorCount += 1;
          unauthCount += 1;
        } else if (res.status === "forbidden") {
          errorCount += 1;
          forbiddenCount += 1;
        } else if (res.status === "error") {
          errorCount += 1;
          otherErrCount += 1;
        }

        if (res.quota) {
          if (res.quota.unlimited) {
            unlimitedCount += 1;
          } else {
            const rem = computeRemainingForSummary(res.quota);
            if (rem !== null) {
              const cur = (res.quota.currency || "N/A").trim().toUpperCase() || "N/A";
              currencyTotals.set(cur, (currencyTotals.get(cur) || 0) + rem);
            }
          }
        }
      }
    }

    dom.kpiTotalKeys.textContent = String(total);
    const v = state.vault || {};
    const lockedSuffix = (v.locked_count || 0) > 0 ? ` · Khóa: ${v.locked_count}` : "";
    dom.kpiTotalSub.textContent =
      total === 0
        ? "Chưa có key nào"
        : `Fernet: ${v.persisted_count ?? 0} · RAM: ${v.ram_count ?? 0}${lockedSuffix}`;

    dom.kpiQuotaKeys.textContent = String(quotaCount);
    dom.kpiQuotaSub.textContent =
      unlimitedCount > 0
        ? `Gồm ${unlimitedCount} key không giới hạn`
        : "Đọc được hạn mức / số dư";

    dom.kpiModelsOnlyKeys.textContent = String(modelsOnlyCount);
    dom.kpiModelsOnlySub.textContent =
      uncheckedCount > 0 ? `Chưa kiểm tra: ${uncheckedCount}` : "Hợp lệ nhưng không lộ số dư";

    dom.kpiErrorKeys.textContent = String(errorCount);
    dom.kpiErrorSub.textContent =
      errorCount > 0
        ? `401: ${unauthCount} · 403: ${forbiddenCount} · Khác: ${otherErrCount}`
        : "401, 403 hoặc lỗi kết nối";

    if (currencyTotals.size === 0) {
      dom.kpiBalancesList.innerHTML = `<span class="kpi-balance-empty">—</span>`;
      dom.kpiBalancesSub.textContent =
        unlimitedCount > 0
          ? `${unlimitedCount} key không giới hạn`
          : "Chưa có số dư khả dụng";
    } else {
      const priority = ["USD", "USD*", "CNY", "CREDITS", "TOKENS", "EUR", "VND"];
      const sorted = Array.from(currencyTotals.entries()).sort(([a], [b]) => {
        const ia = priority.indexOf(a);
        const ib = priority.indexOf(b);
        if (ia !== -1 || ib !== -1) {
          return (ia === -1 ? 999 : ia) - (ib === -1 ? 999 : ib);
        }
        return a.localeCompare(b);
      });
      dom.kpiBalancesList.innerHTML = sorted
        .map(([curr, sum]) => {
          const fullVal = formatNumber(sum, 4);
          const displayVal =
            curr === "TOKENS" && Math.abs(sum) >= 10000
              ? formatCompactTokens(sum)
              : fullVal;
          const titleAttr = `${fullVal} ${curr}`;
          return `<span class="kpi-balance-pill tabular" title="${escapeHtml(
            titleAttr
          )}"><span>${escapeHtml(
            displayVal
          )}</span><span class="kpi-balance-curr">${escapeHtml(curr)}</span></span>`;
        })
        .join("");
      dom.kpiBalancesSub.textContent =
        unlimitedCount > 0
          ? `Gom theo tiền tệ (+ ${unlimitedCount} key unlimited)`
          : "Tổng số dư còn lại theo tiền tệ";
    }
  }

  function renderQuotaCellHtml(quota) {
    if (!quota) {
      return `<span class="quota-meta">—</span>`;
    }
    if (quota.unlimited) {
      const usedText =
        typeof quota.used === "number" && Number.isFinite(quota.used)
          ? `Đã dùng: ${formatAmount(quota.used, quota.currency)}`
          : "Không giới hạn hạn mức";
      const note = quota.unit_note ? ` · ${quota.unit_note}` : "";
      return `
        <div class="quota-cell">
          <div class="quota-numbers">
            <span class="badge badge-success">Không giới hạn</span>
          </div>
          <div class="quota-meta">${escapeHtml(usedText + note)}</div>
        </div>
      `;
    }

    const curr = quota.currency || "";
    const hasTotal = typeof quota.total === "number" && Number.isFinite(quota.total) && quota.total > 0;
    const hasUsed = typeof quota.used === "number" && Number.isFinite(quota.used);
    const hasRem = typeof quota.remaining === "number" && Number.isFinite(quota.remaining);
    const computedRem = hasRem ? quota.remaining : (hasTotal && hasUsed ? Math.max(0, quota.total - quota.used) : null);

    let barHtml = "";
    if (hasTotal && computedRem !== null) {
      const pct = Math.max(0, Math.min(100, (computedRem / quota.total) * 100));
      let barClass = "";
      if (pct < 10) barClass = "crit";
      else if (pct < 30) barClass = "warn";
      barHtml = `
        <div class="quota-progress-track" title="Còn lại ${pct.toFixed(1)}%">
          <div class="quota-progress-fill ${barClass}" data-style="width: ${pct.toFixed(1)}%"></div>
        </div>
      `;
    }

    const topLeft =
      computedRem !== null
        ? `<strong>${escapeHtml(formatAmount(computedRem, curr))}</strong>`
        : hasUsed
        ? `Đã dùng ${escapeHtml(formatAmount(quota.used, curr))}`
        : "—";

    const topRight = hasTotal ? `/ ${escapeHtml(formatAmount(quota.total, curr))}` : "";

    const metaParts = [];
    if (hasTotal && hasUsed && computedRem !== null) {
      metaParts.push(`Đã dùng: ${formatAmount(quota.used, curr)}`);
    }
    if (quota.unit_note) metaParts.push(quota.unit_note);
    if (quota.expires_at) metaParts.push(`HH: ${quota.expires_at}`);

    return `
      <div class="quota-cell">
        <div class="quota-numbers tabular">
          <span>${topLeft}</span>
          <span class="quota-meta">${topRight}</span>
        </div>
        ${barHtml}
        ${metaParts.length ? `<div class="quota-meta">${escapeHtml(metaParts.join(" · "))}</div>` : ""}
      </div>
    `;
  }

  function renderKeysTable() {
    const filtered = getVisibleKeys();
    const hasActiveFilter =
      state.searchQuery.trim() !== "" ||
      state.statusFilter !== "all" ||
      state.persistFilter !== "all" ||
      (state.family && state.family !== "all");
    dom.btnClearFilters.classList.toggle("hidden", !hasActiveFilter);

    const p = state.pagination || {};
    const total = Number(p.total ?? filtered.length);
    const start = total === 0 ? 0 : (Number(p.page ?? 1) - 1) * Number(p.page_size ?? 25) + 1;
    const end = Math.min(total, start + filtered.length - 1);
    dom.tableSummaryText.textContent =
      total === 0
        ? "Không có key nào khớp điều kiện"
        : `Hiển thị ${start}–${Math.max(start, end)} trong ${total} key${
            state.totalKeys && state.totalKeys !== total ? ` (tổng ${state.totalKeys})` : ""
          }`;

    if (filtered.length === 0) {
      dom.keysTableBody.innerHTML = "";
      dom.keysEmptyState.classList.remove("hidden");
      updateSelectAllCheckbox(filtered);
      return;
    }

    dom.keysEmptyState.classList.add("hidden");

    const rowsHtml = filtered
      .map((rec) => {
        const res = rec.last_result;
        const isChecking = state.checkingIds.has(rec.id);
        const isSelected = state.selectedIds.has(rec.id);
        const statusKey = res?.status || "unchecked";
        const statusMeta = getStatusMeta(statusKey);

        const labelDisplay = rec.label?.trim() ? rec.label : "(Chưa đặt tên)";
        const persistBadge = rec.persist
          ? `<span class="badge badge-success" title="Mã hóa Fernet trên ổ đĩa">Fernet</span>`
          : `<span class="badge badge-muted" title="Chỉ lưu tạm trong RAM">RAM</span>`;
        const lockedBadge = rec.locked
          ? `<span class="badge badge-danger" title="Không giải mã được bằng khóa Vault hiện tại">Bị khóa</span>`
          : "";

        const detectedProvider = res?.detected_provider;
        const showDetected = detectedProvider && detectedProvider !== rec.provider;

        const reasonText = rec.locked
          ? "Bị khóa do sai khóa Vault (api_key_enc được giữ nguyên)"
          : res?.status_reason || (res ? "" : "Chưa chạy kiểm tra");

        const modelCountHtml = res
          ? `<button type="button" class="btn btn-xs btn-ghost tabular" data-action="inspect" data-key-id="${escapeHtml(
              rec.id
            )}" title="Xem danh sách model">${escapeHtml(String(res.model_count ?? (res.models?.length || 0)))}</button>`
          : `<span class="quota-meta">—</span>`;

        const latencyHtml = res
          ? `<span class="tabular">${escapeHtml(String(res.latency_ms ?? 0))} ms</span>`
          : `<span class="quota-meta">—</span>`;

        const recheckLabel = isChecking
          ? `<span class="btn-spinner" aria-hidden="true"></span><span>Đang check</span>`
          : `<span>Check lại</span>`;

        const rowClasses = [
          rec.locked ? "row-locked" : "",
          isChecking ? "row-checking" : "",
        ]
          .filter(Boolean)
          .join(" ");

        return `
          <tr class="${rowClasses}" data-key-id="${escapeHtml(rec.id)}">
            <td class="col-check">
              <input
                type="checkbox"
                class="row-checkbox"
                data-key-id="${escapeHtml(rec.id)}"
                ${isSelected ? "checked" : ""}
                aria-label="Chọn key ${escapeHtml(labelDisplay)}"
              />
            </td>
            <td>
              <div class="label-cell">
                <div class="label-top">
                  <span class="key-label-text">${escapeHtml(labelDisplay)}</span>
                  ${persistBadge}
                  ${lockedBadge}
                </div>
                <span class="key-url-text mono">${escapeHtml(rec.base_url)}</span>
              </div>
            </td>
            <td>
              <code class="masked-key-chip mono">${escapeHtml(rec.masked_key || "—")}</code>
            </td>
            <td>
              <div class="provider-cell">
                <span class="mono">${escapeHtml(rec.provider || "auto")}</span>
                ${
                  showDetected
                    ? `<span class="provider-detected mono">→ ${escapeHtml(detectedProvider)}</span>`
                    : ""
                }
              </div>
            </td>
            <td>
              <div class="status-cell">
                <div>
                  <span class="badge ${statusMeta.badgeClass}">${escapeHtml(statusMeta.label)}</span>
                </div>
                <span class="status-reason" title="${escapeHtml(reasonText)}">${escapeHtml(reasonText)}</span>
              </div>
            </td>
            <td>${renderQuotaCellHtml(res?.quota || null)}</td>
            <td class="col-num">${modelCountHtml}</td>
            <td class="col-num">${latencyHtml}</td>
            <td class="col-actions">
              <div class="row-actions">
                <button
                  type="button"
                  class="btn btn-xs btn-secondary"
                  data-action="recheck"
                  data-key-id="${escapeHtml(rec.id)}"
                  ${rec.locked || isChecking ? "disabled" : ""}
                  title="${rec.locked ? "Key đang bị khóa" : "Kiểm tra lại key này"}"
                >${recheckLabel}</button>
                <button
                  type="button"
                  class="btn btn-xs btn-ghost"
                  data-action="inspect"
                  data-key-id="${escapeHtml(rec.id)}"
                >Chi tiết/JSON</button>
                <button
                  type="button"
                  class="btn btn-xs btn-warning"
                  data-action="probe"
                  data-key-id="${escapeHtml(rec.id)}"
                  ${rec.locked || isChecking ? "disabled" : ""}
                  title="${rec.locked ? "Key đang bị khóa" : "Gửi probe nhỏ (~1-5 tokens) để đo RPM/TPM"}"
                >Probe RPM/TPM</button>
                <button
                  type="button"
                  class="btn btn-xs btn-danger-ghost"
                  data-action="delete"
                  data-key-id="${escapeHtml(rec.id)}"
                >Xóa</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    dom.keysTableBody.innerHTML = rowsHtml;
    updateSelectAllCheckbox(filtered);
  }

  function renderFamilyTabs() {
    const families = Array.isArray(state.families) ? state.families : [];
    const totalAll = Number(state.totalKeys || 0);
    const parts = [];

    parts.push(
      `<button type="button" class="family-tab${
        !state.family || state.family === "all" ? " is-active" : ""
      }" role="tab" aria-selected="${!state.family || state.family === "all"}" data-family="all">Tất cả<span class="family-tab-count">${totalAll}</span></button>`
    );

    for (const fam of families) {
      const slug = String(fam.slug || "");
      if (!slug) continue;
      const isActive = state.family === slug;
      parts.push(
        `<button type="button" class="family-tab${isActive ? " is-active" : ""}" role="tab" aria-selected="${isActive}" data-family="${escapeHtml(
          slug
        )}" title="Chỉ hiện key có model thuộc ${escapeHtml(fam.label || slug)}">${escapeHtml(
          fam.label || slug
        )}<span class="family-tab-count">${Number(fam.count || 0)}</span></button>`
      );
    }

    dom.familyTabs.innerHTML = parts.join("");
  }

  function renderPager() {
    const p = state.pagination || {};
    const total = Number(p.total ?? 0);
    const totalPages = Number(p.total_pages ?? 1);
    const page = Number(p.page ?? 1);

    // A single short page needs no controls; hide the bar entirely.
    if (total === 0) {
      dom.keysPager.classList.add("hidden");
      return;
    }
    dom.keysPager.classList.remove("hidden");

    const size = Number(p.page_size ?? state.pageSize ?? 25);
    const start = (page - 1) * size + 1;
    const end = Math.min(total, page * size);
    dom.pagerInfo.textContent = `Trang ${page}/${totalPages} · key ${start}–${end} / ${total}`;
    dom.pagerPages.textContent = `${page} / ${totalPages}`;

    dom.btnFirstPage.disabled = page <= 1;
    dom.btnPrevPage.disabled = page <= 1;
    dom.btnNextPage.disabled = page >= totalPages;
    dom.btnLastPage.disabled = page >= totalPages;
  }

  function goToPage(page) {
    const totalPages = Number(state.pagination?.total_pages ?? 1);
    const target = Math.max(1, Math.min(Number(page) || 1, totalPages));
    if (target === state.page) return;
    state.page = target;
    void loadKeys();
  }

  // ---------- Insights: quota ring, token estimates, usage heatmap ----------

  // The app runs under `style-src 'self'`, which makes the browser DROP every
  // inline style attribute written through innerHTML. Markup therefore emits
  // `data-style="prop:value;..."` and this pass applies it through the CSSOM
  // (allowed under CSP). Without it the donut and quota bars render flat.
  function applyDeferredStyles(root = document) {
    const nodes = root.querySelectorAll("[data-style]");
    for (const node of nodes) {
      const css = node.getAttribute("data-style");
      if (!css) continue;
      for (const decl of css.split(";")) {
        const idx = decl.indexOf(":");
        if (idx < 0) continue;
        const prop = decl.slice(0, idx).trim();
        const value = decl.slice(idx + 1).trim();
        if (prop && value) node.style.setProperty(prop, value);
      }
      node.removeAttribute("data-style");
    }
  }

  function ringBackground(pct, fromColor, toColor) {
    // conic-gradient needs a hard stop at the used share; the remainder is track.
    const safe = Math.max(0, Math.min(100, Number(pct) || 0));
    return `conic-gradient(${toColor} 0turn ${safe / 100}turn, ${fromColor} ${safe / 100}turn 1turn)`;
  }

  function renderRing(container, legendEl, ring, opts = {}) {
    const pct = ring && typeof ring.percent_remaining === "number" ? ring.percent_remaining : null;
    if (pct === null) {
      container.innerHTML = `<div class="ring-empty">${escapeHtml(opts.emptyText || "Chưa có dữ liệu")}</div>`;
      legendEl.innerHTML = "";
      return;
    }

    // Remaining share colors: green when healthy, amber/red as it drains.
    const fill = pct >= 50 ? "#39d353" : pct >= 25 ? "#fbbf24" : "#f87171";
    // The green arc must cover the REMAINING share, so sweep `pct` directly;
    // passing the complement would draw the used portion while labelling it
    // "còn lại" (a 72% healthy key rendered as a one-third arc).
    container.innerHTML = `
      <div class="ring" data-style="background: ${ringBackground(
        pct,
        "rgba(148, 163, 184, 0.16)",
        fill
      )}">
        <div class="ring-center">
          <span class="ring-pct" data-style="color: ${fill}">${pct.toFixed(1)}%</span>
          <span class="ring-cap">${escapeHtml(opts.caption || "còn lại")}</span>
        </div>
      </div>
    `;

    const rows = [];
    if (typeof ring.remaining === "number") {
      rows.push({
        label: "Còn lại",
        value: opts.formatValue ? opts.formatValue(ring.remaining) : formatNumber(ring.remaining),
        color: fill,
      });
    }
    if (typeof ring.used === "number") {
      rows.push({
        label: "Đã dùng",
        value: opts.formatValue ? opts.formatValue(ring.used) : formatNumber(ring.used),
        color: "rgba(148, 163, 184, 0.5)",
      });
    }
    if (typeof ring.total === "number") {
      rows.push({
        label: "Tổng",
        value: opts.formatValue ? opts.formatValue(ring.total) : formatNumber(ring.total),
        color: "rgba(148, 163, 184, 0.3)",
      });
    }

    legendEl.innerHTML = rows
      .map(
        (row) => `
        <div class="ring-legend-row">
          <span class="ring-legend-key"><span class="ring-swatch" data-style="background: ${row.color}"></span>${escapeHtml(
          row.label
        )}</span>
          <span class="ring-legend-val">${escapeHtml(row.value)}</span>
        </div>`
      )
      .join("");
  }

  function renderInsights() {
    const data = state.insights;
    if (!data) return;

    const rings = Array.isArray(data.rings) ? data.rings : [];
    const dominant = rings[0] || data.ring || null;
    const cur = (dominant && dominant.currency) || "";

    renderRing(dom.insightRingWrap, dom.insightRingLegend, dominant, {
      caption: cur ? `còn lại (${cur})` : "còn lại",
      emptyText: "Chưa có dữ liệu quota",
      formatValue: (v) => formatAmount(v, cur),
    });

    // Extra currency rings are listed compactly beneath the donut.
    const otherRings = rings.slice(1);
    if (otherRings.length > 0) {
      dom.insightRingLegend.insertAdjacentHTML(
        "beforeend",
        otherRings
          .map(
            (r) => `
          <div class="ring-legend-row">
            <span class="ring-legend-key"><span class="ring-swatch" data-style="background: rgba(148, 163, 184, 0.45)"></span>${escapeHtml(
              r.currency || "?"
            )} còn lại</span>
            <span class="ring-legend-val">${escapeHtml(formatAmount(r.remaining, r.currency || ""))}${
              typeof r.percent_remaining === "number" ? ` · ${r.percent_remaining.toFixed(1)}%` : ""
            }</span>
          </div>`
          )
          .join("")
      );
    }

    const tokenRing = data.token_ring || {};
    renderRing(dom.insightTokenRingWrap, dom.insightTokenLegend, tokenRing, {
      caption: "TPM còn lại",
      emptyText: "Chưa có dữ liệu TPM",
      formatValue: (v) => `${formatCompactTokens(v)} token`,
    });

    // Capacity estimates: what the reported ceilings translate to per second.
    const rate = data.rate_estimates || {};
    const est = [];
    if (typeof rate.tokens_per_second === "number") {
      est.push({ label: "Token / giây (ước tính)", value: `${formatNumber(rate.tokens_per_second, 2)} tok/s` });
    }
    if (typeof rate.requests_per_second === "number") {
      est.push({ label: "Request / giây (ước tính)", value: `${formatNumber(rate.requests_per_second, 2)} req/s` });
    }
    if (typeof rate.tpm_limit === "number") {
      est.push({ label: "TPM tổng", value: formatCompactTokens(rate.tpm_limit) });
    }
    if (typeof rate.rpm_limit === "number") {
      est.push({ label: "RPM tổng", value: formatCompactTokens(rate.rpm_limit) });
    }
    if (typeof rate.keys_reporting === "number") {
      est.push({ label: "Key báo hạn mức", value: String(rate.keys_reporting) });
    }
    if (typeof rate.tokens_per_second === "number") {
      // Tokens one could push in a 1-hour burst at the reported ceiling.
      est.push({
        label: "Token / giờ (ước tính)",
        value: `${formatCompactTokens(rate.tokens_per_second * 3600)} token`,
      });
    }

    if (est.length === 0) {
      dom.insightEstimates.innerHTML = `<div class="kv-item kv-item-wide"><span class="kv-label">Chưa có dữ liệu</span><span class="kv-value">—</span></div>`;
    } else {
      dom.insightEstimates.innerHTML = est
        .map(
          (item) => `
        <div class="kv-item">
          <span class="kv-label">${escapeHtml(item.label)}</span>
          <span class="kv-value">${escapeHtml(item.value)}</span>
        </div>`
        )
        .join("");
    }

    renderHeatmap(data.calendar || {});
    applyDeferredStyles();
  }

  function renderHeatmap(calendar) {
    const cells = Array.isArray(calendar.cells) ? calendar.cells : [];
    const weeks = Array.isArray(calendar.weeks) ? calendar.weeks : [];
    const peak = Number(calendar.peak || 0);

    if (cells.length === 0) {
      dom.insightHeatmap.innerHTML = "";
      dom.insightHeatmapSummary.textContent = "Chưa có dữ liệu lịch sử sử dụng.";
      return;
    }

    // Quantile-free bucketing against the peak keeps the scale readable when one
    // day dominates; four levels mirror GitHub's intensity ramp.
    const byDay = new Map(cells.map((c) => [c.d, c]));
    const levelFor = (used) => {
      if (!used || used <= 0) return 0;
      if (peak <= 0) return 1;
      const ratio = used / peak;
      if (ratio >= 0.75) return 4;
      if (ratio >= 0.5) return 3;
      if (ratio >= 0.25) return 2;
      return 1;
    };

    const html = [];
    for (const week of weeks) {
      for (const day of week) {
        const cell = byDay.get(day);
        if (!cell) {
          html.push(`<span class="heat-cell level-0" title="${escapeHtml(day)}"></span>`);
          continue;
        }
        if (cell.future) {
          html.push(`<span class="heat-cell is-future" title="${escapeHtml(day)} (chưa tới)"></span>`);
          continue;
        }
        const level = levelFor(cell.used);
        const tip = `${day}: ${formatNumber(cell.used, 4)} đã dùng`;
        html.push(
          `<span class="heat-cell level-${level}" title="${escapeHtml(tip)}"></span>`
        );
      }
    }

    dom.insightHeatmap.innerHTML = html.join("");

    const activeDays = Number(calendar.active_days || 0);
    const totalUsed = Number(calendar.total_used || 0);
    const days = Number(calendar.days || 0);
    const trackedDays = Number(calendar.tracked_days || 0);

    if (activeDays > 0) {
      dom.insightHeatmapSummary.textContent = `${activeDays} ngày có sử dụng trong ${days} ngày · tổng ${formatNumber(
        totalUsed,
        4
      )} · cao nhất ${formatNumber(peak, 4)}/ngày`;
    } else if (trackedDays > 0) {
      // One snapshot cannot produce a per-day delta: the counter is cumulative.
      dom.insightHeatmapSummary.textContent = `Đã ghi nhận ${trackedDays} ngày có số liệu. Cần ít nhất 2 lần kiểm tra khác ngày để tính mức sử dụng mỗi ngày.`;
    } else {
      dom.insightHeatmapSummary.textContent = `Chưa có lịch sử sử dụng. Mỗi lần kiểm tra key sẽ lưu lại một mốc quota cho ngày hôm đó.`;
    }
  }

  function updateSelectAllCheckbox(filteredKeys = getVisibleKeys()) {
    if (filteredKeys.length === 0) {
      dom.checkboxSelectAll.checked = false;
      dom.checkboxSelectAll.indeterminate = false;
      return;
    }
    let selectedVisible = 0;
    for (const rec of filteredKeys) {
      if (state.selectedIds.has(rec.id)) selectedVisible += 1;
    }
    dom.checkboxSelectAll.checked = selectedVisible === filteredKeys.length;
    dom.checkboxSelectAll.indeterminate =
      selectedVisible > 0 && selectedVisible < filteredKeys.length;
  }

  function updateSelectionControls() {
    const count = state.selectedIds.size;
    dom.selectedCountBadge.textContent = String(count);
    dom.btnCheckSelected.disabled = count === 0 || state.isBatchRunning;
    dom.btnCheckAll.disabled = state.keys.length === 0 || state.isBatchRunning;
  }

  // ---------- Form Handling (Quick Check & Add Key) ----------

  function hasAnyCustomFieldsInput() {
    return Boolean(
      dom.inputQuotaUrl.value.trim() ||
        dom.inputTotalPath.value.trim() ||
        dom.inputUsedPath.value.trim() ||
        dom.inputRemainingPath.value.trim() ||
        dom.inputCurrencyPath.value.trim()
    );
  }

  function syncCustomConfigPanelForProvider() {
    if (dom.selectProvider.value === "custom") {
      dom.customConfigPanel.classList.remove("hidden");
      dom.btnToggleCustomConfig.setAttribute("aria-expanded", "true");
    } else if (!hasAnyCustomFieldsInput()) {
      dom.customConfigPanel.classList.add("hidden");
      dom.btnToggleCustomConfig.setAttribute("aria-expanded", "false");
    }
  }

  function buildCustomConfigFromForm() {
    const quotaUrl = dom.inputQuotaUrl.value.trim();
    const httpMethod = (dom.selectCustomMethod.value || "GET").toUpperCase();
    const authMode = dom.selectAuthMode.value;
    const authName = dom.inputAuthName.value.trim() || AUTH_DEFAULT_NAMES[authMode] || "Authorization";
    const totalPath = dom.inputTotalPath.value.trim();
    const usedPath = dom.inputUsedPath.value.trim();
    const remainingPath = dom.inputRemainingPath.value.trim();
    const currencyPath = dom.inputCurrencyPath.value.trim();
    const rawDivisor = dom.inputUnitDivisor.value.trim();

    const hasAnyCustomField = hasAnyCustomFieldsInput();

    if (!hasAnyCustomField) {
      return { customConfig: null, error: null };
    }

    if (!quotaUrl) {
      return {
        customConfig: null,
        error: "Vui lòng nhập Quota URL (`quota_url`) khi cấu hình Custom Endpoint.",
      };
    }

    let divisor = 1.0;
    if (rawDivisor !== "") {
      divisor = Number(rawDivisor);
      if (!Number.isFinite(divisor) || divisor <= 0) {
        return {
          customConfig: null,
          error: "Hệ số chia (`unit_divisor`) phải là số dương lớn hơn 0.",
        };
      }
    }

    return {
      customConfig: {
        quota_url: quotaUrl,
        http_method: httpMethod,
        auth_mode: authMode,
        auth_name: authName,
        total_path: totalPath,
        used_path: usedPath,
        remaining_path: remainingPath,
        currency_path: currencyPath,
        unit_divisor: divisor,
      },
      error: null,
    };
  }

  function readKeyFormPayload() {
    const baseUrl = dom.inputBaseUrl.value.trim();
    const apiKey = dom.inputApiKey.value.trim();
    const label = dom.inputLabel.value.trim();
    const provider = dom.selectProvider.value;
    const persist = dom.togglePersist.checked;

    if (!baseUrl) {
      return { error: "Vui lòng nhập Base URL." };
    }
    if (!apiKey) {
      return { error: "Vui lòng nhập API Key." };
    }

    const { customConfig, error } = buildCustomConfigFromForm();
    if (error) {
      return { error };
    }

    return {
      payload: {
        label,
        base_url: baseUrl,
        api_key: apiKey,
        provider,
        persist,
        custom_config: customConfig,
      },
      error: null,
    };
  }

  async function handleQuickCheck() {
    showAlert(dom.formErrorAlert, "");
    const { payload, error } = readKeyFormPayload();
    if (error) {
      showAlert(dom.formErrorAlert, error);
      return;
    }

    setButtonLoading(dom.btnQuickCheck, true);
    dom.btnSaveAndCheck.disabled = true;
    try {
      const data = await apiJson("/api/check/quick", {
        method: "POST",
        body: JSON.stringify({
          label: payload.label,
          base_url: payload.base_url,
          api_key: payload.api_key,
          provider: payload.provider,
          custom_config: payload.custom_config,
        }),
      });

      const result = data?.result || null;
      state.quickSession = {
        label: payload.label,
        base_url: payload.base_url,
        api_key: payload.api_key,
        provider: payload.provider,
        custom_config: payload.custom_config,
        masked_key: data?.masked_key || "—",
        result,
      };

      renderQuickBanner();
      openInspectorQuick();
      showToast("Đã hoàn tất Quick Check", "success");
    } catch (err) {
      showAlert(dom.formErrorAlert, `Quick Check thất bại: ${err.message}`);
    } finally {
      setButtonLoading(dom.btnQuickCheck, false);
      dom.btnSaveAndCheck.disabled = false;
    }
  }

  async function handleSaveAndCheck(event) {
    event.preventDefault();
    showAlert(dom.formErrorAlert, "");
    const { payload, error } = readKeyFormPayload();
    if (error) {
      showAlert(dom.formErrorAlert, error);
      return;
    }

    setButtonLoading(dom.btnSaveAndCheck, true);
    dom.btnQuickCheck.disabled = true;
    let savedId = null;

    try {
      const addData = await apiJson("/api/keys", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const savedKey = addData?.key;
      savedId = savedKey?.id || null;

      // Clear sensitive secret and label after persisting, keep base_url for convenience
      dom.inputApiKey.value = "";
      dom.inputLabel.value = "";

      await loadKeys({ silent: true });

      if (savedId) {
        state.checkingIds.add(savedId);
        renderKeysTable();
        try {
          await apiJson(`/api/check/${encodeURIComponent(savedId)}`, {
            method: "POST",
          });
          showToast("Đã lưu và kiểm tra API Key thành công", "success");
        } catch (checkErr) {
          showToast(`Đã lưu key nhưng check gặp lỗi: ${checkErr.message}`, "warning", 5500);
        } finally {
          state.checkingIds.delete(savedId);
          await loadKeys({ silent: true });
        }
      } else {
        showToast("Đã lưu API Key", "success");
      }
    } catch (err) {
      showAlert(dom.formErrorAlert, `Không thể lưu key: ${err.message}`);
    } finally {
      setButtonLoading(dom.btnSaveAndCheck, false);
      dom.btnQuickCheck.disabled = false;
    }
  }

  function renderQuickBanner() {
    const qs = state.quickSession;
    if (!qs || !qs.result) {
      dom.quickResultBanner.classList.add("hidden");
      return;
    }
    const meta = getStatusMeta(qs.result.status);
    const quotaText = qs.result.quota
      ? qs.result.quota.unlimited
        ? "Không giới hạn"
        : `Số dư: ${formatAmount(
            computeRemainingForSummary(qs.result.quota),
            qs.result.quota.currency
          )}`
      : `${qs.result.model_count ?? (qs.result.models?.length || 0)} model`;

    dom.quickResultSummary.textContent = `${qs.masked_key} · ${meta.label} · ${quotaText} · ${
      qs.result.latency_ms ?? 0
    } ms`;
    dom.quickResultBanner.classList.remove("hidden");
  }

  // ---------- Key Row Actions (Recheck, Batch, Delete, Probe) ----------

  async function recheckSingleKey(keyId) {
    if (!keyId || state.checkingIds.has(keyId)) return;
    state.checkingIds.add(keyId);
    renderKeysTable();
    if (state.inspector.open && state.inspector.mode === "saved" && state.inspector.keyId === keyId) {
      setButtonLoading(dom.btnInspectorRecheck, true);
    }

    try {
      await apiJson(`/api/check/${encodeURIComponent(keyId)}`, {
        method: "POST",
      });
      await loadKeys({ silent: true });
      showToast("Đã kiểm tra lại key", "success");
      void loadInsights({ silent: true });
    } catch (err) {
      showToast(`Check thất bại: ${err.message}`, "danger", 5000);
    } finally {
      state.checkingIds.delete(keyId);
      setButtonLoading(dom.btnInspectorRecheck, false);
      renderKeysTable();
      if (state.inspector.open) renderInspector();
    }
  }

  const MAX_BATCH_KEYS = 200; // must match MAX_BATCH_KEYS in app/main.py

  async function runBatchCheck(idsOrNull, triggerButton) {
    if (state.isBatchRunning) return;
    state.isBatchRunning = true;
    setButtonLoading(triggerButton, true);
    updateSelectionControls();

    const targetIds = Array.isArray(idsOrNull)
      ? idsOrNull
      : state.keys.filter((k) => !k.locked).map((k) => k.id);
    for (const id of targetIds) state.checkingIds.add(id);
    renderKeysTable();

    dom.batchBannerTitle.textContent = "Đang kiểm tra hàng loạt trên máy chủ...";
    dom.batchBannerSummary.textContent =
      "Đang chờ phản hồi thực tế từ các endpoint nhà cung cấp (không hiển thị tiến trình giả).";
    dom.batchSkippedList.classList.add("hidden");
    dom.batchSkippedList.innerHTML = "";
    dom.batchBanner.classList.remove("hidden");

    try {
      // The API caps a request at MAX_BATCH_KEYS; split client-side so "Check tất cả"
      // keeps working past that limit instead of failing with HTTP 400.
      const chunks = [];
      if (Array.isArray(idsOrNull)) {
        for (let i = 0; i < targetIds.length; i += MAX_BATCH_KEYS) {
          chunks.push(targetIds.slice(i, i + MAX_BATCH_KEYS));
        }
      }
      if (chunks.length === 0) chunks.push(idsOrNull == null ? null : idsOrNull);

      const merged = { results: [], skipped: [] };
      for (let i = 0; i < chunks.length; i += 1) {
        if (chunks.length > 1) {
          dom.batchBannerSummary.textContent = `Đang kiểm tra lô ${i + 1}/${chunks.length} (${targetIds.length} key)...`;
        }
        const data = await apiJson("/api/check/batch", {
          method: "POST",
          body: JSON.stringify({ ids: chunks[i] }),
        });
        if (Array.isArray(data?.results)) merged.results.push(...data.results);
        if (Array.isArray(data?.skipped)) merged.skipped.push(...data.skipped);
        // Refresh incrementally so the table fills in as batches land.
        await loadKeys({ silent: true });
        renderKeysTable();
      }

      renderBatchReport(merged);
      showToast("Hoàn tất kiểm tra hàng loạt", "success");
      void loadInsights({ silent: true });
    } catch (err) {
      dom.batchBannerTitle.textContent = "Kiểm tra hàng loạt thất bại";
      dom.batchBannerSummary.textContent = err.message;
      showToast(`Lỗi kiểm tra hàng loạt: ${err.message}`, "danger", 5500);
    } finally {
      state.isBatchRunning = false;
      for (const id of targetIds) state.checkingIds.delete(id);
      setButtonLoading(triggerButton, false);
      updateSelectionControls();
      renderKeysTable();
      if (state.inspector.open) renderInspector();
    }
  }

  function renderBatchReport(data) {
    const rawResults = data?.results;
    let resultEntries = [];
    if (Array.isArray(rawResults)) {
      resultEntries = rawResults;
    } else if (rawResults && typeof rawResults === "object") {
      resultEntries = Object.values(rawResults);
    }

    let okQuota = 0;
    let okModels = 0;
    let errors = 0;
    for (const item of resultEntries) {
      const res = item?.result || item?.last_result || item;
      const st = res?.status;
      if (st === "ok_quota") okQuota += 1;
      else if (st === "ok_models_only") okModels += 1;
      else if (st) errors += 1;
    }

    const skipped = Array.isArray(data?.skipped) ? data.skipped : [];
    dom.batchBannerTitle.textContent = "Kết quả kiểm tra hàng loạt";
    dom.batchBannerSummary.textContent = `Đã xử lý ${resultEntries.length} key (Có Quota: ${okQuota}, Chỉ có Model: ${okModels}, Lỗi/Từ chối: ${errors}) · Bỏ qua: ${skipped.length}`;

    if (skipped.length > 0) {
      const itemsHtml = skipped
        .map((s) => {
          const name = s.label || s.id || "(Không rõ)";
          return `<li><strong>${escapeHtml(name)}</strong>: ${escapeHtml(s.reason || "Bị bỏ qua")}</li>`;
        })
        .join("");
      dom.batchSkippedList.innerHTML = `<strong>Các mục bị bỏ qua (${skipped.length}):</strong><ul>${itemsHtml}</ul>`;
      dom.batchSkippedList.classList.remove("hidden");
    } else {
      dom.batchSkippedList.innerHTML = "";
      dom.batchSkippedList.classList.add("hidden");
    }

    dom.batchBanner.classList.remove("hidden");
  }

  function requestDeleteKey(keyId) {
    const rec = state.keys.find((k) => k.id === keyId);
    if (!rec) return;
    const displayName = rec.label?.trim() || rec.base_url || rec.masked_key;

    openConfirmModal({
      title: "Xác nhận xóa API Key",
      message: `Bạn có chắc muốn xóa key "${displayName}" (${rec.masked_key}) khỏi ${
        rec.persist ? "Vault cục bộ" : "RAM"
      }?`,
      warning: rec.persist
        ? "Hành động này sẽ xóa vĩnh viễn bản ghi mã hóa khỏi file vault cục bộ."
        : "",
      confirmLabel: "Xóa key",
      confirmClass: "btn-danger-ghost",
      showProbeModel: false,
      onConfirm: async () => {
        await apiJson(`/api/keys/${encodeURIComponent(keyId)}`, {
          method: "DELETE",
        });
        state.selectedIds.delete(keyId);
        if (state.inspector.open && state.inspector.mode === "saved" && state.inspector.keyId === keyId) {
          closeInspector();
        }
        await loadKeys({ silent: true });
        showToast(`Đã xóa key "${displayName}"`, "success");
      },
    });
  }

  function requestProbe({ mode, keyId = null }) {
    let models = [];
    let titleLabel = "";
    if (mode === "saved") {
      const rec = state.keys.find((k) => k.id === keyId);
      if (!rec) return;
      if (rec.locked) {
        showToast("Không thể Probe key đang bị khóa", "warning");
        return;
      }
      models = Array.isArray(rec.last_result?.models) ? rec.last_result.models : [];
      titleLabel = rec.label?.trim() || rec.masked_key || rec.base_url;
    } else {
      const qs = state.quickSession;
      if (!qs || !qs.api_key) {
        showToast("Thiếu thông tin API Key của phiên Quick Check để Probe", "warning");
        return;
      }
      models = Array.isArray(qs.result?.models) ? qs.result.models : [];
      titleLabel = `Quick Check (${qs.masked_key || qs.base_url})`;
    }

    openConfirmModal({
      title: "Xác nhận Probe RPM / TPM",
      message: `Tiến hành đo giới hạn tốc độ (RPM/TPM) cho "${titleLabel}"?`,
      warning:
        "Cảnh báo tiêu tốn token: Lệnh Probe sẽ gửi một request chat/messages thật cực nhỏ (~1–5 tokens) tới nhà cung cấp để đọc HTTP headers (x-ratelimit-*). Chỉ tiếp tục nếu bạn đồng ý.",
      confirmLabel: "Đồng ý Probe (~1–5 tokens)",
      confirmClass: "btn-warning",
      showProbeModel: true,
      models,
      onConfirm: async (selectedModel) => {
        if (mode === "saved") {
          setButtonLoading(dom.btnInspectorProbe, true);
          try {
            await apiJson(`/api/probe/${encodeURIComponent(keyId)}`, {
              method: "POST",
              body: JSON.stringify({
                confirm_spend: true,
                model: selectedModel,
              }),
            });
            await loadKeys({ silent: true });
            if (state.inspector.open) renderInspector();
            showToast("Đã hoàn tất Probe RPM/TPM", "success");
          } finally {
            setButtonLoading(dom.btnInspectorProbe, false);
          }
        } else {
          const qs = state.quickSession;
          setButtonLoading(dom.btnInspectorProbe, true);
          try {
            const data = await apiJson("/api/probe/quick", {
              method: "POST",
              body: JSON.stringify({
                base_url: qs.base_url,
                api_key: qs.api_key,
                provider: qs.provider,
                custom_config: qs.custom_config,
                confirm_spend: true,
                model: selectedModel,
              }),
            });
            const nextResult = data?.result || (data?.status ? data : null);
            if (nextResult) {
              const prev = state.quickSession.result;
              const merged = { ...nextResult };
              if (!merged.quota && prev?.quota) {
                merged.quota = prev.quota;
                if (prev.status === "ok_quota" && merged.status === "ok_models_only") {
                  merged.status = prev.status;
                }
              }
              if ((!Array.isArray(merged.models) || merged.models.length === 0) && Array.isArray(prev?.models) && prev.models.length > 0) {
                merged.models = prev.models;
                merged.model_count = prev.model_count ?? prev.models.length;
              }
              if (Array.isArray(prev?.traces) && prev.traces.length > 0) {
                merged.traces = [...prev.traces, ...(Array.isArray(merged.traces) ? merged.traces : [])];
              }
              state.quickSession.result = merged;
              if (data?.masked_key) state.quickSession.masked_key = data.masked_key;
              renderQuickBanner();
              if (state.inspector.open) renderInspector();
            }
            showToast("Đã hoàn tất Probe RPM/TPM (Quick Check)", "success");
          } finally {
            setButtonLoading(dom.btnInspectorProbe, false);
          }
        }
      },
    });
  }

  // ---------- Inspector Drawer ----------

  function getInspectedRecord() {
    if (state.inspector.mode === "saved") {
      // The record may live on a page we are no longer viewing, so fall back to
      // the cached copy captured when the drawer was opened.
      return (
        state.keys.find((k) => k.id === state.inspector.keyId) ||
        (state.inspector.cachedRecord && state.inspector.cachedRecord.id === state.inspector.keyId
          ? state.inspector.cachedRecord
          : null)
      );
    }
    if (state.inspector.mode === "quick" && state.quickSession) {
      return {
        id: null,
        label: state.quickSession.label || "Quick Check (Chưa lưu)",
        base_url: state.quickSession.base_url,
        provider: state.quickSession.provider,
        masked_key: state.quickSession.masked_key,
        persist: false,
        locked: false,
        custom_config: state.quickSession.custom_config,
        created_at: null,
        last_result: state.quickSession.result,
        isQuick: true,
      };
    }
    return null;
  }

  function openInspectorSaved(keyId) {
    state.inspector.open = true;
    state.inspector.mode = "saved";
    state.inspector.keyId = keyId;
    state.inspector.cachedRecord = state.keys.find((k) => k.id === keyId) || null;
    state.inspector.modelFilter = "";
    dom.inputModelFilter.value = "";
    renderInspector();
    showDrawer();
    void loadKeyDetail(keyId);
  }

  // The list endpoint omits raw_json bodies (they can be megabytes per key),
  // so the Inspector fetches the full record on demand.
  async function loadKeyDetail(keyId) {
    try {
      const data = await apiJson(`/api/keys/${encodeURIComponent(keyId)}`);
      const full = data?.key;
      if (!full) return;
      const idx = state.keys.findIndex((k) => k.id === keyId);
      if (idx >= 0) state.keys[idx] = full;
      if (state.inspector.keyId === keyId) state.inspector.cachedRecord = full;
      if (
        state.inspector.open &&
        state.inspector.mode === "saved" &&
        state.inspector.keyId === keyId
      ) {
        renderInspector();
      }
    } catch (err) {
      // Non-fatal: the drawer still shows everything the list response contained.
      console.warn("Không tải được chi tiết key:", err?.message || err);
    }
  }

  function openInspectorQuick() {
    if (!state.quickSession) return;
    state.inspector.open = true;
    state.inspector.mode = "quick";
    state.inspector.keyId = null;
    state.inspector.modelFilter = "";
    dom.inputModelFilter.value = "";
    renderInspector();
    showDrawer();
  }

  function showDrawer() {
    dom.inspectorBackdrop.classList.remove("hidden");
    dom.inspectorBackdrop.setAttribute("aria-hidden", "false");
    dom.inspectorDrawer.classList.add("open");
    dom.inspectorDrawer.setAttribute("aria-hidden", "false");
  }

  function closeInspector() {
    state.inspector.open = false;
    dom.inspectorDrawer.classList.remove("open");
    dom.inspectorDrawer.setAttribute("aria-hidden", "true");
    dom.inspectorBackdrop.classList.add("hidden");
    dom.inspectorBackdrop.setAttribute("aria-hidden", "true");
  }

  function renderInspector() {
    const rec = getInspectedRecord();
    if (!rec) return;

    const res = rec.last_result;
    const statusKey = res?.status || "unchecked";
    const statusMeta = getStatusMeta(statusKey);

    dom.inspectorTitle.textContent = rec.label?.trim() || (rec.isQuick ? "Quick Check (Chưa lưu)" : "(Chưa đặt tên)");
    dom.inspectorSubtitle.textContent = `${rec.masked_key || "—"} · ${
      res?.normalized_base_url || rec.base_url || "—"
    }`;

    dom.inspectorStatusBadge.className = `badge ${statusMeta.badgeClass}`;
    dom.inspectorStatusBadge.textContent = statusMeta.label;

    const metaParts = [];
    metaParts.push(`Provider: ${res?.detected_provider || rec.provider || "auto"}`);
    if (res?.latency_ms != null) metaParts.push(`Độ trễ: ${res.latency_ms} ms`);
    if (res?.checked_at) metaParts.push(`Kiểm tra lúc: ${formatDateTime(res.checked_at)}`);
    if (rec.locked) metaParts.push("Trạng thái Vault: Bị khóa");
    if (res?.status_reason) metaParts.push(`Lý do: ${res.status_reason}`);
    dom.inspectorMetaRow.innerHTML = metaParts
      .map((part) => `<span>${escapeHtml(part)}</span>`)
      .join("");

    dom.btnInspectorRecheck.classList.toggle("hidden", Boolean(rec.isQuick));
    const isRechecking = Boolean(rec.id && state.checkingIds.has(rec.id));
    setButtonLoading(dom.btnInspectorRecheck, isRechecking);
    if (rec.locked) dom.btnInspectorRecheck.disabled = true;

    const canSaveQuick = Boolean(rec.isQuick && state.quickSession?.api_key);
    dom.btnInspectorSaveQuick.classList.toggle("hidden", !canSaveQuick);

    dom.btnInspectorProbe.disabled = Boolean(rec.locked) || (rec.isQuick && !state.quickSession?.api_key);

    renderInspectorQuota(res);
    renderInspectorRateLimits(res);
    renderInspectorModels(res);
    renderInspectorTracesAndJson(rec, res);
    applyDeferredStyles(dom.inspectorDrawer || document);
  }

  function renderInspectorQuota(res) {
    if (!res) {
      dom.inspectorQuotaBody.innerHTML = `<p class="quota-meta">Key chưa được kiểm tra. Nhấn "Check lại" để lấy dữ liệu.</p>`;
      return;
    }
    const q = res.quota;
    if (!q) {
      dom.inspectorQuotaBody.innerHTML = `<p class="quota-meta">${escapeHtml(
        res.status_reason || "Nhà cung cấp không trả về endpoint Quota / số dư."
      )}</p>`;
      return;
    }

    const curr = q.currency || "";
    const rem = computeRemainingForSummary(q);
    const items = [
      { label: "Tổng hạn mức", value: q.unlimited ? "Không giới hạn" : formatAmount(q.total, curr) },
      { label: "Đã sử dụng", value: formatAmount(q.used, curr) },
      { label: "Còn lại", value: q.unlimited ? "Không giới hạn" : formatAmount(rem, curr) },
      { label: "Tiền tệ", value: curr || "—" },
      // Expiry + the free-text unit note get the full row: a lone tile in a 4-col
      // grid leaves a dead gap, and long raw-unit strings need the width.
      { label: "Hết hạn", value: q.expires_at ? formatDateTime(q.expires_at) : "—", wide: true },
    ];
    if (q.unit_note) {
      items.push({ label: "Ghi chú đơn vị", value: q.unit_note, wide: true });
    }

    const gridHtml = items
      .map(
        (item) => `
        <div class="kv-item${item.wide ? " kv-item-wide" : ""}">
          <span class="kv-label">${escapeHtml(item.label)}</span>
          <span class="kv-value tabular">${escapeHtml(item.value)}</span>
        </div>
      `
      )
      .join("");

    let barHtml = "";
    if (!q.unlimited && typeof q.total === "number" && q.total > 0 && rem !== null) {
      const pct = Math.max(0, Math.min(100, (rem / q.total) * 100));
      let barClass = "";
      if (pct < 10) barClass = "crit";
      else if (pct < 30) barClass = "warn";
      barHtml = `
        <div data-style="margin-top: 10px;">
          <div class="quota-numbers" data-style="margin-bottom:4px;">
            <span class="quota-meta">Tỷ lệ số dư còn lại</span>
            <span class="tabular" data-style="font-size:0.8rem;font-weight:700;">${pct.toFixed(1)}%</span>
          </div>
          <div class="quota-progress-track">
            <div class="quota-progress-fill ${barClass}" data-style="width:${pct.toFixed(1)}%"></div>
          </div>
        </div>
      `;
    }

    dom.inspectorQuotaBody.innerHTML = `<div class="kv-grid">${gridHtml}</div>${barHtml}`;
  }

  function renderInspectorRateLimits(res) {
    const rl = res?.rate_limits;
    if (!rl) {
      dom.inspectorRateLimitBody.innerHTML = `
        <p class="quota-meta" data-style="margin:0;">
          Chưa có dữ liệu RPM/TPM. Một số nhà cung cấp chỉ trả về header giới hạn tốc độ khi gọi
          <strong>Probe RPM/TPM</strong> (tốn ~1–5 tokens).
        </p>
      `;
      return;
    }

    const fmtInt = (n) => (typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : "—");
    const items = [
      { label: "RPM Limit", value: fmtInt(rl.rpm_limit) },
      { label: "RPM Remaining", value: fmtInt(rl.rpm_remaining) },
      { label: "TPM Limit", value: fmtInt(rl.tpm_limit) },
      { label: "TPM Remaining", value: fmtInt(rl.tpm_remaining) },
      { label: "Reset Requests", value: rl.reset_requests || "—" },
      { label: "Reset Tokens", value: rl.reset_tokens || "—" },
    ];

    const gridHtml = items
      .map(
        (item) => `
        <div class="kv-item">
          <span class="kv-label">${escapeHtml(item.label)}</span>
          <span class="kv-value tabular">${escapeHtml(item.value)}</span>
        </div>
      `
      )
      .join("");

    const sourceHtml = rl.source
      ? `<p class="quota-meta" data-style="margin:8px 0 0;">Nguồn header: <span class="mono">${escapeHtml(rl.source)}</span></p>`
      : "";

    dom.inspectorRateLimitBody.innerHTML = `<div class="kv-grid">${gridHtml}</div>${sourceHtml}`;
  }

  function renderInspectorModels(res) {
    const allModels = Array.isArray(res?.models) ? res.models : [];
    const filter = state.inspector.modelFilter.trim().toLowerCase();
    const filtered = filter
      ? allModels.filter((m) => String(m).toLowerCase().includes(filter))
      : allModels;

    dom.inspectorModelCount.textContent =
      filter && allModels.length > 0
        ? `${filtered.length}/${allModels.length}`
        : String(res?.model_count ?? allModels.length);

    dom.btnCopyAllModels.disabled = allModels.length === 0;

    if (allModels.length === 0) {
      dom.inspectorModelsList.innerHTML = `<span class="quota-meta">Không có model nào được trả về.</span>`;
      return;
    }
    if (filtered.length === 0) {
      dom.inspectorModelsList.innerHTML = `<span class="quota-meta">Không khớp model nào với "${escapeHtml(
        state.inspector.modelFilter
      )}".</span>`;
      return;
    }

    dom.inspectorModelsList.innerHTML = filtered
      .map(
        (modelId) =>
          `<button type="button" class="model-chip" data-model-id="${escapeHtml(
            modelId
          )}" title="Bấm để sao chép model ID">${escapeHtml(modelId)}</button>`
      )
      .join("");
  }

  function renderInspectorTracesAndJson(rec, res) {
    const traces = Array.isArray(res?.traces) ? res.traces : [];
    dom.inspectorTracesCount.textContent = String(traces.length);

    if (traces.length === 0) {
      dom.inspectorTracesPane.innerHTML = `<span class="quota-meta">Chưa có HTTP trace nào.</span>`;
    } else {
      dom.inspectorTracesPane.innerHTML = traces
        .map((t, index) => {
          const statusBadge = t.ok
            ? `<span class="badge badge-success">HTTP ${escapeHtml(String(t.http_status ?? "OK"))}</span>`
            : `<span class="badge badge-danger">${
                t.http_status ? `HTTP ${escapeHtml(String(t.http_status))}` : "Lỗi mạng"
              }</span>`;

          const rawJsonStr =
            t.raw_json !== null && t.raw_json !== undefined
              ? JSON.stringify(t.raw_json, null, 2)
              : "";

          return `
            <div class="trace-item">
              <div class="trace-head">
                <div class="trace-url-row">
                  <span class="badge badge-accent mono">${escapeHtml(t.method || "GET")}</span>
                  <span class="mono">${escapeHtml(t.url || "—")}</span>
                </div>
                <div class="trace-meta-row">
                  ${statusBadge}
                  <span class="tabular">${escapeHtml(String(t.elapsed_ms ?? 0))} ms</span>
                </div>
              </div>
              <div class="trace-body">
                ${t.summary ? `<div>${escapeHtml(t.summary)}</div>` : ""}
                ${
                  t.error
                    ? `<div data-style="color:#fca5a5;margin-top:3px;">Lỗi: ${escapeHtml(t.error)}</div>`
                    : ""
                }
                ${
                  rawJsonStr
                    ? `<details class="trace-raw" data-trace-index="${index}">
                        <summary>Xem raw JSON phản hồi</summary>
                        <pre><code>${escapeHtml(rawJsonStr)}</code></pre>
                      </details>`
                    : ""
                }
              </div>
            </div>
          `;
        })
        .join("");
    }

    const fullPayload = rec.isQuick ? { masked_key: rec.masked_key, result: res } : rec;
    dom.inspectorRawJson.textContent = JSON.stringify(fullPayload, null, 2);

    const showTraces = state.inspector.activeTab === "traces";
    dom.tabBtnTraces.classList.toggle("active", showTraces);
    dom.tabBtnTraces.setAttribute("aria-selected", String(showTraces));
    dom.tabBtnJson.classList.toggle("active", !showTraces);
    dom.tabBtnJson.setAttribute("aria-selected", String(!showTraces));
    dom.inspectorTracesPane.classList.toggle("hidden", !showTraces);
    dom.inspectorJsonPane.classList.toggle("hidden", showTraces);
  }

  async function saveQuickSessionKey() {
    const qs = state.quickSession;
    if (!qs || !qs.api_key) return;
    setButtonLoading(dom.btnInspectorSaveQuick, true);
    try {
      const addData = await apiJson("/api/keys", {
        method: "POST",
        body: JSON.stringify({
          label: qs.label || "",
          base_url: qs.base_url,
          api_key: qs.api_key,
          provider: qs.provider || "auto",
          persist: dom.togglePersist.checked,
          custom_config: qs.custom_config || null,
        }),
      });
      const newId = addData?.key?.id;
      await loadKeys({ silent: true });
      if (newId) {
        await apiJson(`/api/check/${encodeURIComponent(newId)}`, { method: "POST" });
        await loadKeys({ silent: true });
        openInspectorSaved(newId);
      }
      showToast("Đã lưu key vào Vault", "success");
    } catch (err) {
      showToast(`Không thể lưu key: ${err.message}`, "danger", 5000);
    } finally {
      setButtonLoading(dom.btnInspectorSaveQuick, false);
    }
  }

  // ---------- Modals (Bulk Import, Vault Restore, Confirmation) ----------

  function openModal(backdropEl) {
    backdropEl.classList.remove("hidden");
    backdropEl.setAttribute("aria-hidden", "false");
  }

  function closeModal(backdropEl) {
    backdropEl.classList.add("hidden");
    backdropEl.setAttribute("aria-hidden", "true");
  }

  function openBulkImportModal() {
    showAlert(dom.bulkErrorAlert, "");
    dom.bulkResultPanel.classList.add("hidden");
    dom.bulkSkippedSection.classList.add("hidden");
    dom.bulkSkippedBody.innerHTML = "";
    dom.btnCheckBulkAdded.classList.add("hidden");
    state.bulkAddedIds = [];
    openModal(dom.bulkModalBackdrop);
    dom.bulkText.focus();
  }

  async function handleBulkImportSubmit(event) {
    event.preventDefault();
    showAlert(dom.bulkErrorAlert, "");

    const text = dom.bulkText.value;
    if (!text.trim()) {
      showAlert(dom.bulkErrorAlert, "Vui lòng dán ít nhất 1 dòng API Key.");
      return;
    }

    setButtonLoading(dom.btnSubmitBulk, true);
    try {
      const data = await apiJson("/api/keys/bulk", {
        method: "POST",
        body: JSON.stringify({
          text,
          default_base_url: dom.bulkDefaultBaseUrl.value.trim(),
          default_provider: dom.bulkDefaultProvider.value,
          persist: dom.bulkPersist.checked,
        }),
      });

      const addedList = Array.isArray(data?.added) ? data.added : [];
      const addedCount = Array.isArray(data?.added)
        ? data.added.length
        : Number(data?.added) || 0;
      const skipped = Array.isArray(data?.skipped) ? data.skipped : [];

      state.bulkAddedIds = addedList.map((k) => k?.id).filter(Boolean);

      dom.bulkResultSummary.innerHTML = `
        <strong>Kết quả nhập:</strong>
        Đã thêm <span class="badge badge-success">${escapeHtml(String(addedCount))}</span>
        · Bỏ qua <span class="badge ${skipped.length ? "badge-warning" : "badge-muted"}">${escapeHtml(
        String(skipped.length)
      )}</span>
      `;

      if (skipped.length > 0) {
        dom.bulkSkippedBody.innerHTML = skipped
          .map(
            (item) => `
            <tr>
              <td class="tabular">${escapeHtml(String(item.line ?? "—"))}</td>
              <td class="mono">${escapeHtml(item.raw ?? "")}</td>
              <td>${escapeHtml(item.reason ?? "Không hợp lệ")}</td>
            </tr>
          `
          )
          .join("");
        dom.bulkSkippedSection.classList.remove("hidden");
      } else {
        dom.bulkSkippedBody.innerHTML = "";
        dom.bulkSkippedSection.classList.add("hidden");
      }

      dom.bulkResultPanel.classList.remove("hidden");
      dom.btnCheckBulkAdded.classList.toggle("hidden", state.bulkAddedIds.length === 0);

      await loadKeys({ silent: true });
      showToast(`Đã nhập ${addedCount} key (bỏ qua ${skipped.length})`, addedCount > 0 ? "success" : "warning");
      void loadInsights({ silent: true });
    } catch (err) {
      showAlert(dom.bulkErrorAlert, `Nhập hàng loạt thất bại: ${err.message}`);
    } finally {
      setButtonLoading(dom.btnSubmitBulk, false);
    }
  }

  function openRestoreVaultModal() {
    showAlert(dom.restoreErrorAlert, "");
    dom.restoreResultPanel.classList.add("hidden");
    dom.restoreWarningBox.classList.add("hidden");
    dom.restoreFileInput.value = "";
    dom.restoreJsonText.value = "";
    dom.restoreFilePreview.classList.add("hidden");
    dom.restoreFilePreview.textContent = "";
    openModal(dom.restoreModalBackdrop);
  }

  async function handleRestoreFileChange(event) {
    showAlert(dom.restoreErrorAlert, "");
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const content = await file.text();
      dom.restoreJsonText.value = content;
      const parsed = JSON.parse(content);
      const recordList = Array.isArray(parsed?.records)
        ? parsed.records
        : Array.isArray(parsed?.keys)
        ? parsed.keys
        : null;
      const count = recordList ? recordList.length : "?";
      const fp = parsed?.key_fingerprint || "không rõ";
      dom.restoreFilePreview.textContent = `Tệp: ${file.name} · Số key: ${count} · Fingerprint: ${fp}`;
      dom.restoreFilePreview.classList.remove("hidden");
    } catch {
      dom.restoreFilePreview.classList.add("hidden");
      showAlert(dom.restoreErrorAlert, "Tệp đã chọn không phải JSON hợp lệ.");
    }
  }

  async function handleRestoreSubmit(event) {
    event.preventDefault();
    showAlert(dom.restoreErrorAlert, "");
    dom.restoreResultPanel.classList.add("hidden");

    const rawText = dom.restoreJsonText.value.trim();
    if (!rawText) {
      showAlert(dom.restoreErrorAlert, "Vui lòng chọn tệp sao lưu hoặc dán JSON sao lưu.");
      return;
    }

    let backupObj = null;
    try {
      backupObj = JSON.parse(rawText);
    } catch {
      showAlert(dom.restoreErrorAlert, "Nội dung JSON không đúng cú pháp.");
      return;
    }

    const modeInput = dom.restoreForm.querySelector('input[name="restoreMode"]:checked');
    const mode = modeInput ? modeInput.value : "merge";

    setButtonLoading(dom.btnSubmitRestore, true);
    try {
      const res = await apiJson("/api/vault/restore", {
        method: "POST",
        body: JSON.stringify({
          backup: backupObj,
          mode,
        }),
      });

      const imported = res?.imported_count ?? 0;
      const locked = res?.locked_count ?? 0;
      const skipped = res?.skipped_count ?? 0;
      const warning = res?.warning || "";

      dom.restoreResultSummary.innerHTML = `
        <strong>Khôi phục hoàn tất (${escapeHtml(mode)}):</strong>
        Đã nhập <strong>${escapeHtml(String(imported))}</strong> ·
        Bị khóa (sai khóa): <strong>${escapeHtml(String(locked))}</strong> ·
        Bỏ qua: <strong>${escapeHtml(String(skipped))}</strong>
      `;

      if (warning) {
        dom.restoreWarningBox.textContent = warning;
        dom.restoreWarningBox.classList.remove("hidden");
      } else {
        dom.restoreWarningBox.textContent = "";
        dom.restoreWarningBox.classList.add("hidden");
      }

      dom.restoreResultPanel.classList.remove("hidden");
      await loadKeys({ silent: true });
      showToast(`Đã khôi phục ${imported} key`, locked > 0 ? "warning" : "success");
    } catch (err) {
      showAlert(dom.restoreErrorAlert, `Khôi phục thất bại: ${err.message}`);
    } finally {
      setButtonLoading(dom.btnSubmitRestore, false);
    }
  }

  function openConfirmModal({
    title,
    message,
    warning = "",
    confirmLabel = "Xác nhận",
    confirmClass = "btn-warning",
    showProbeModel = false,
    models = [],
    onConfirm,
  }) {
    dom.confirmModalTitle.textContent = title;
    dom.confirmModalMessage.textContent = message;
    showAlert(dom.confirmModalWarning, warning);

    dom.probeModelGroup.classList.toggle("hidden", !showProbeModel);
    if (showProbeModel) {
      const options = [
        `<option value="">Tự động chọn model phù hợp (mặc định)</option>`,
        ...models.slice(0, 120).map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`),
        `<option value="__custom__">Nhập model thủ công...</option>`,
      ];
      dom.probeModelSelect.innerHTML = options.join("");
      dom.probeModelSelect.value = models.length > 0 ? models[0] : "";
      dom.probeModelCustomInput.value = "";
      dom.probeModelCustomInput.classList.add("hidden");
    }

    dom.btnProceedConfirm.className = `btn ${confirmClass}`;
    const labelSpan = dom.btnProceedConfirm.querySelector("span:last-child");
    if (labelSpan) labelSpan.textContent = confirmLabel;

    state.confirmAction = onConfirm;
    openModal(dom.confirmModalBackdrop);
  }

  async function handleConfirmProceed() {
    if (!state.confirmAction) return;
    let selectedModel = null;
    if (!dom.probeModelGroup.classList.contains("hidden")) {
      const val = dom.probeModelSelect.value;
      if (val === "__custom__") {
        selectedModel = dom.probeModelCustomInput.value.trim() || null;
      } else {
        selectedModel = val || null;
      }
    }

    const action = state.confirmAction;
    setButtonLoading(dom.btnProceedConfirm, true);
    try {
      await action(selectedModel);
      closeModal(dom.confirmModalBackdrop);
      state.confirmAction = null;
    } catch (err) {
      showToast(`Thao tác thất bại: ${err.message}`, "danger", 5500);
    } finally {
      setButtonLoading(dom.btnProceedConfirm, false);
    }
  }

  // ---------- Event Binding ----------

  function bindEvents() {
    // Toolbar buttons
    dom.btnCheckAll.addEventListener("click", () => runBatchCheck(null, dom.btnCheckAll));
    dom.btnCheckSelected.addEventListener("click", () => {
      const ids = Array.from(state.selectedIds);
      if (ids.length > 0) runBatchCheck(ids, dom.btnCheckSelected);
    });
    dom.btnOpenBulkImport.addEventListener("click", openBulkImportModal);
    dom.btnExportCsv.addEventListener("click", () =>
      downloadEndpoint("/api/export/results?format=csv", "api-quota-results.csv", dom.btnExportCsv)
    );
    dom.btnExportJson.addEventListener("click", () =>
      downloadEndpoint("/api/export/results?format=json", "api-quota-results.json", dom.btnExportJson)
    );
    dom.btnBackupVault.addEventListener("click", () =>
      downloadEndpoint("/api/vault/backup", "api-quota-vault-backup.json", dom.btnBackupVault)
    );
    dom.btnOpenRestoreVault.addEventListener("click", openRestoreVaultModal);
    dom.btnRefreshKeys.addEventListener("click", () => loadKeys());

    // Preset chips
    dom.presetChips.addEventListener("click", (event) => {
      const chip = event.target.closest("[data-preset-url]");
      if (!chip) return;
      dom.inputBaseUrl.value = chip.dataset.presetUrl || "";
      if (chip.dataset.presetProvider) {
        dom.selectProvider.value = chip.dataset.presetProvider;
        syncCustomConfigPanelForProvider();
      }
      dom.inputApiKey.focus();
    });

    // API key eye toggle
    dom.btnToggleApiKey.addEventListener("click", () => {
      const isHidden = dom.inputApiKey.type === "password";
      dom.inputApiKey.type = isHidden ? "text" : "password";
      dom.iconEyeOpen.classList.toggle("hidden", isHidden);
      dom.iconEyeClosed.classList.toggle("hidden", !isHidden);
    });

    // Provider change -> auto-open on "custom", collapse when switching away without custom fields
    dom.selectProvider.addEventListener("change", syncCustomConfigPanelForProvider);

    // Custom config collapsible toggle
    dom.btnToggleCustomConfig.addEventListener("click", () => {
      const expanded = dom.btnToggleCustomConfig.getAttribute("aria-expanded") === "true";
      dom.btnToggleCustomConfig.setAttribute("aria-expanded", String(!expanded));
      dom.customConfigPanel.classList.toggle("hidden", expanded);
    });

    // Auth mode default sync
    dom.selectAuthMode.addEventListener("change", () => {
      const nextMode = dom.selectAuthMode.value;
      const curName = dom.inputAuthName.value.trim();
      if (!curName || curName === AUTH_DEFAULT_NAMES[state.lastAuthMode]) {
        dom.inputAuthName.value = AUTH_DEFAULT_NAMES[nextMode] || "Authorization";
      }
      state.lastAuthMode = nextMode;
    });

    // Persist toggle descriptive label
    dom.togglePersist.addEventListener("change", () => {
      const checked = dom.togglePersist.checked;
      dom.persistModeTitle.textContent = checked
        ? "Lưu mã hóa cục bộ (Fernet)"
        : "Chỉ giữ RAM";
      dom.persistModeDesc.textContent = checked
        ? "Lưu xuống vault cục bộ được mã hóa; bỏ chọn nếu chỉ muốn giữ trên RAM"
        : "Key chỉ tồn tại trong bộ nhớ RAM và sẽ biến mất khi tắt máy chủ";
    });

    // Form submit & Quick Check
    dom.btnQuickCheck.addEventListener("click", handleQuickCheck);
    dom.keyForm.addEventListener("submit", handleSaveAndCheck);
    dom.btnOpenQuickInspector.addEventListener("click", openInspectorQuick);
    dom.btnCloseBatchBanner.addEventListener("click", () => dom.batchBanner.classList.add("hidden"));

    // Table filters — these run server-side, so they reset to page 1.
    let searchTimer = null;
    dom.inputSearch.addEventListener("input", () => {
      state.searchQuery = dom.inputSearch.value;
      state.page = 1;
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(() => void loadKeys({ silent: true }), 260);
    });
    dom.selectStatusFilter.addEventListener("change", () => {
      state.statusFilter = dom.selectStatusFilter.value;
      state.page = 1;
      void loadKeys();
    });
    dom.selectPersistFilter.addEventListener("change", () => {
      state.persistFilter = dom.selectPersistFilter.value;
      state.page = 1;
      void loadKeys();
    });
    dom.btnClearFilters.addEventListener("click", () => {
      state.searchQuery = "";
      state.statusFilter = "all";
      state.persistFilter = "all";
      state.family = "all";
      state.page = 1;
      dom.inputSearch.value = "";
      dom.selectStatusFilter.value = "all";
      dom.selectPersistFilter.value = "all";
      void loadKeys();
      void loadInsights({ silent: true });
    });

    // Family tabs: pagination by model family detected from each key.
    dom.familyTabs.addEventListener("click", (event) => {
      const tab = event.target.closest("[data-family]");
      if (!tab) return;
      const next = tab.dataset.family || "all";
      if (next === state.family) return;
      state.family = next;
      state.page = 1;
      void loadKeys();
      void loadInsights({ silent: true });
    });

    // Pager controls
    dom.btnFirstPage.addEventListener("click", () => goToPage(1));
    dom.btnPrevPage.addEventListener("click", () => goToPage(state.page - 1));
    dom.btnNextPage.addEventListener("click", () => goToPage(state.page + 1));
    dom.btnLastPage.addEventListener("click", () => goToPage(state.pagination?.total_pages ?? 1));
    dom.selectPageSize.addEventListener("change", () => {
      state.pageSize = Number(dom.selectPageSize.value) || 25;
      state.page = 1;
      void loadKeys();
    });

    // Insights range chips
    dom.insightsRange.addEventListener("click", (event) => {
      const chip = event.target.closest("[data-days]");
      if (!chip) return;
      const days = Number(chip.dataset.days);
      if (!Number.isFinite(days) || days === state.insightsDays) return;
      state.insightsDays = days;
      for (const btn of dom.insightsRange.querySelectorAll("[data-days]")) {
        btn.classList.toggle("is-active", btn === chip);
      }
      void loadInsights();
    });

    // Select All checkbox
    dom.checkboxSelectAll.addEventListener("change", () => {
      const filtered = getVisibleKeys();
      const shouldSelect = dom.checkboxSelectAll.checked;
      for (const rec of filtered) {
        if (shouldSelect) state.selectedIds.add(rec.id);
        else state.selectedIds.delete(rec.id);
      }
      renderKeysTable();
      updateSelectionControls();
    });

    // Delegated table events
    dom.keysTableBody.addEventListener("change", (event) => {
      const cb = event.target.closest(".row-checkbox");
      if (!cb) return;
      const keyId = cb.dataset.keyId;
      if (!keyId) return;
      if (cb.checked) state.selectedIds.add(keyId);
      else state.selectedIds.delete(keyId);
      updateSelectAllCheckbox();
      updateSelectionControls();
    });

    dom.keysTableBody.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-action]");
      if (!btn) return;
      const action = btn.dataset.action;
      const keyId = btn.dataset.keyId;
      if (!keyId) return;

      if (action === "recheck") recheckSingleKey(keyId);
      else if (action === "inspect") openInspectorSaved(keyId);
      else if (action === "probe") requestProbe({ mode: "saved", keyId });
      else if (action === "delete") requestDeleteKey(keyId);
    });

    // Inspector drawer controls
    dom.btnCloseInspector.addEventListener("click", closeInspector);
    dom.inspectorBackdrop.addEventListener("click", closeInspector);
    dom.btnInspectorRecheck.addEventListener("click", () => {
      if (state.inspector.mode === "saved" && state.inspector.keyId) {
        recheckSingleKey(state.inspector.keyId);
      }
    });
    dom.btnInspectorSaveQuick.addEventListener("click", saveQuickSessionKey);
    dom.btnInspectorProbe.addEventListener("click", () => {
      requestProbe({
        mode: state.inspector.mode,
        keyId: state.inspector.keyId,
      });
    });

    dom.inputModelFilter.addEventListener("input", () => {
      state.inspector.modelFilter = dom.inputModelFilter.value;
      const rec = getInspectedRecord();
      if (rec) renderInspectorModels(rec.last_result);
    });

    dom.inspectorModelsList.addEventListener("click", (event) => {
      const chip = event.target.closest("[data-model-id]");
      if (!chip) return;
      const modelId = chip.dataset.modelId;
      if (modelId) copyToClipboard(modelId, `Đã copy model: ${modelId}`);
    });

    dom.btnCopyAllModels.addEventListener("click", () => {
      const rec = getInspectedRecord();
      const models = rec?.last_result?.models || [];
      if (models.length > 0) {
        copyToClipboard(models.join("\n"), `Đã copy ${models.length} model`);
      }
    });

    dom.tabBtnTraces.addEventListener("click", () => {
      state.inspector.activeTab = "traces";
      const rec = getInspectedRecord();
      if (rec) renderInspectorTracesAndJson(rec, rec.last_result);
    });

    dom.tabBtnJson.addEventListener("click", () => {
      state.inspector.activeTab = "json";
      const rec = getInspectedRecord();
      if (rec) renderInspectorTracesAndJson(rec, rec.last_result);
    });

    dom.btnCopyFullJson.addEventListener("click", () => {
      const text = dom.inspectorRawJson.textContent || "";
      if (text) copyToClipboard(text, "Đã copy JSON chi tiết");
    });

    // Bulk import modal
    dom.btnCloseBulkModal.addEventListener("click", () => closeModal(dom.bulkModalBackdrop));
    dom.btnCancelBulkModal.addEventListener("click", () => closeModal(dom.bulkModalBackdrop));
    dom.bulkModalBackdrop.addEventListener("click", (event) => {
      if (event.target === dom.bulkModalBackdrop) closeModal(dom.bulkModalBackdrop);
    });
    dom.bulkForm.addEventListener("submit", handleBulkImportSubmit);
    dom.btnCheckBulkAdded.addEventListener("click", () => {
      const ids = state.bulkAddedIds.slice();
      closeModal(dom.bulkModalBackdrop);
      if (ids.length > 0) runBatchCheck(ids, dom.btnCheckAll);
    });

    // Vault restore modal
    dom.btnCloseRestoreModal.addEventListener("click", () => closeModal(dom.restoreModalBackdrop));
    dom.btnCancelRestoreModal.addEventListener("click", () => closeModal(dom.restoreModalBackdrop));
    dom.restoreModalBackdrop.addEventListener("click", (event) => {
      if (event.target === dom.restoreModalBackdrop) closeModal(dom.restoreModalBackdrop);
    });
    dom.restoreFileInput.addEventListener("change", handleRestoreFileChange);
    dom.restoreForm.addEventListener("submit", handleRestoreSubmit);

    // Confirmation modal
    const closeConfirm = () => {
      state.confirmAction = null;
      closeModal(dom.confirmModalBackdrop);
    };
    dom.btnCloseConfirmModal.addEventListener("click", closeConfirm);
    dom.btnCancelConfirm.addEventListener("click", closeConfirm);
    dom.confirmModalBackdrop.addEventListener("click", (event) => {
      if (event.target === dom.confirmModalBackdrop) closeConfirm();
    });
    dom.btnProceedConfirm.addEventListener("click", handleConfirmProceed);
    dom.probeModelSelect.addEventListener("change", () => {
      const isCustom = dom.probeModelSelect.value === "__custom__";
      dom.probeModelCustomInput.classList.toggle("hidden", !isCustom);
      if (isCustom) dom.probeModelCustomInput.focus();
    });

    // Global Escape key closes top-most open modal or drawer
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      if (!dom.confirmModalBackdrop.classList.contains("hidden")) {
        closeConfirm();
      } else if (!dom.bulkModalBackdrop.classList.contains("hidden")) {
        closeModal(dom.bulkModalBackdrop);
      } else if (!dom.restoreModalBackdrop.classList.contains("hidden")) {
        closeModal(dom.restoreModalBackdrop);
      } else if (state.inspector.open) {
        closeInspector();
      }
    });
  }

  function init() {
    cacheDom();
    bindEvents();
    void loadKeys();
    void loadInsights({ silent: true });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
