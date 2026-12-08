/**
 * SecPulse 安全脉搏 — Pure Static Frontend Controller
 * Compatible with GitHub Pages root or project subpath deployments.
 */

(() => {
  const PAGE_SIZE = 48;
  const STORAGE_STARRED_KEY = "secpulse_starred_ids_v1";
  const STORAGE_THEME_KEY = "secpulse_theme_v1";

  const CATEGORY_LABELS = {
    vuln_db: "官方漏洞库",
    intl_news: "国际安全媒体",
    cn_sec: "国内安全社区",
    data_breach: "数据泄露与合规",
  };

  const SEVERITY_META = {
    critical: { label: "严重 Critical", rank: 4, cls: "badge-critical" },
    high: { label: "高危 High", rank: 3, cls: "badge-high" },
    medium: { label: "中危 Medium", rank: 2, cls: "badge-medium" },
    low: { label: "低危 Low", rank: 1, cls: "badge-low" },
    info: { label: "情报资讯", rank: 0, cls: "badge-info" },
  };

  const state = {
    allItems: [],
    sources: [],
    generatedAt: null,
    filteredItems: [],
    visibleCount: PAGE_SIZE,
    category: "all",
    severity: "all",
    region: "all",
    country: "all",
    source: "all",
    timeRange: "all",
    sortBy: "newest",
    tag: "all",
    query: "",
    viewMode: "grid",
    activeDrawerId: null,
    starred: new Set(),
  };

  // Load persisted preferences
  try {
    const savedStars = JSON.parse(localStorage.getItem(STORAGE_STARRED_KEY) || "[]");
    if (Array.isArray(savedStars)) {
      state.starred = new Set(savedStars);
    }
    const savedTheme = localStorage.getItem(STORAGE_THEME_KEY);
    if (savedTheme === "light" || savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", savedTheme);
    }
  } catch (_) {
    // Ignore storage errors in private browsing
  }

  // DOM Elements
  const el = {
    sourceStatusBtn: document.getElementById("sourceStatusBtn"),
    sourceHealthText: document.getElementById("sourceHealthText"),
    updatedMeta: document.getElementById("updatedMeta"),
    exportCsvBtn: document.getElementById("exportCsvBtn"),
    themeToggleBtn: document.getElementById("themeToggleBtn"),
    themeIcon: document.getElementById("themeIcon"),

    kpiTotal: document.getElementById("kpiTotal"),
    kpiKev: document.getElementById("kpiKev"),
    kpiCritical: document.getElementById("kpiCritical"),
    kpiHigh: document.getElementById("kpiHigh"),
    kpi24h: document.getElementById("kpi24h"),

    countAll: document.getElementById("countAll"),
    countVuln: document.getElementById("countVuln"),
    countIntl: document.getElementById("countIntl"),
    countCn: document.getElementById("countCn"),
    countBreach: document.getElementById("countBreach"),

    searchInput: document.getElementById("searchInput"),
    clearSearchBtn: document.getElementById("clearSearchBtn"),
    severitySelect: document.getElementById("severitySelect"),
    countrySelect: document.getElementById("countrySelect"),
    sourceSelect: document.getElementById("sourceSelect"),
    timeSelect: document.getElementById("timeSelect"),
    sortSelect: document.getElementById("sortSelect"),
    regionChips: document.getElementById("regionChips"),
    regCountAll: document.getElementById("regCountAll"),
    regCountSpecific: document.getElementById("regCountSpecific"),
    regCountCN: document.getElementById("regCountCN"),
    regCountNA: document.getElementById("regCountNA"),
    regCountEU: document.getElementById("regCountEU"),
    regCountJPKR: document.getElementById("regCountJPKR"),
    regCountAPAC: document.getElementById("regCountAPAC"),
    regCountOTHER: document.getElementById("regCountOTHER"),
    regCountGLOBAL: document.getElementById("regCountGLOBAL"),
    topicChips: document.getElementById("topicChips"),
    starredCount: document.getElementById("starredCount"),
    resultSummary: document.getElementById("resultSummary"),
    resetFiltersBtn: document.getElementById("resetFiltersBtn"),

    feedContainer: document.getElementById("feedContainer"),
    loadMoreWrap: document.getElementById("loadMoreWrap"),
    loadMoreBtn: document.getElementById("loadMoreBtn"),

    drawerBackdrop: document.getElementById("drawerBackdrop"),
    detailDrawer: document.getElementById("detailDrawer"),
    closeDrawerBtn: document.getElementById("closeDrawerBtn"),
    drawerBadges: document.getElementById("drawerBadges"),
    drawerTitle: document.getElementById("drawerTitle"),
    drawerMeta: document.getElementById("drawerMeta"),
    drawerCvssBox: document.getElementById("drawerCvssBox"),
    drawerSummary: document.getElementById("drawerSummary"),
    drawerCveSection: document.getElementById("drawerCveSection"),
    drawerCves: document.getElementById("drawerCves"),
    drawerTagSection: document.getElementById("drawerTagSection"),
    drawerTags: document.getElementById("drawerTags"),
    drawerStarBtn: document.getElementById("drawerStarBtn"),
    drawerOriginLink: document.getElementById("drawerOriginLink"),

    sourceModalBackdrop: document.getElementById("sourceModalBackdrop"),
    closeSourceModalBtn: document.getElementById("closeSourceModalBtn"),
    footerSourceBtn: document.getElementById("footerSourceBtn"),
    sourceStatusList: document.getElementById("sourceStatusList"),
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatRelativeTime(isoStr) {
    if (!isoStr) return "";
    const date = new Date(isoStr);
    if (Number.isNaN(date.getTime())) return isoStr;
    const diffMs = Date.now() - date.getTime();
    const diffMin = Math.floor(diffMs / 60000);
    if (diffMin < 1) return "刚刚";
    if (diffMin < 60) return `${diffMin} 分钟前`;
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) return `${diffHr} 小时前`;
    const diffDay = Math.floor(diffHr / 24);
    if (diffDay < 30) return `${diffDay} 天前`;
    return date.toLocaleDateString("zh-CN");
  }

  function formatFullTime(isoStr) {
    if (!isoStr) return "";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleString("zh-CN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function syncThemeButton() {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    el.themeIcon.textContent = current === "dark" ? "☀️ 浅色" : "🌙 深色";
  }

  function saveStarred() {
    try {
      localStorage.setItem(STORAGE_STARRED_KEY, JSON.stringify([...state.starred]));
    } catch (_) {}
    el.starredCount.textContent = String(state.starred.size);
  }

  function toggleStar(itemId) {
    if (state.starred.has(itemId)) {
      state.starred.delete(itemId);
    } else {
      state.starred.add(itemId);
    }
    saveStarred();
    applyFilters(false);
    if (state.activeDrawerId === itemId) {
      updateDrawerStarBtn(itemId);
    }
  }

  function normalizeItemGeo(item) {
    if (!Array.isArray(item.regions) || item.regions.length === 0) {
      item.regions = ["GLOBAL"];
    }
    if (!Array.isArray(item.countries) || item.countries.length === 0) {
      item.countries = ["🌐 全球通用"];
    }
  }

  function populateCountriesDropdown() {
    const counts = new Map();
    for (const item of state.allItems) {
      for (const c of item.countries || []) {
        counts.set(c, (counts.get(c) || 0) + 1);
      }
    }
    const sorted = [...counts.entries()].sort((a, b) => {
      if (a[0] === "🌐 全球通用") return 1;
      if (b[0] === "🌐 全球通用") return -1;
      return b[1] - a[1];
    });
    const options = [`<option value="all">全部具体国家/地区 (${sorted.length})</option>`];
    for (const [countryLabel, cnt] of sorted) {
      options.push(`<option value="${escapeHtml(countryLabel)}">${escapeHtml(countryLabel)} (${cnt})</option>`);
    }
    el.countrySelect.innerHTML = options.join("");
  }

  function populateSourcesDropdown() {
    const options = [`<option value="all">全部情报来源 (${state.sources.length})</option>`];
    for (const s of state.sources) {
      const catLabel = CATEGORY_LABELS[s.category] || s.category;
      options.push(
        `<option value="${escapeHtml(s.id)}">[${escapeHtml(catLabel)}] ${escapeHtml(s.name)} (${s.count || 0})</option>`
      );
    }
    el.sourceSelect.innerHTML = options.join("");
  }

  function renderSourceModal() {
    el.sourceStatusList.innerHTML = state.sources
      .map((s) => {
        const ok = s.status === "ok";
        const catLabel = CATEGORY_LABELS[s.category] || s.category;
        return `
          <div class="source-item" data-source-pick="${escapeHtml(s.id)}">
            <div>
              <div class="source-item-name">${escapeHtml(s.name)}</div>
              <div class="source-item-cat">${escapeHtml(catLabel)} · 收录 ${s.count || 0} 条</div>
            </div>
            <div class="${ok ? "source-ok" : "source-err"}">
              ${ok ? "● 在线正常" : "▲ 异常"}
            </div>
          </div>
        `;
      })
      .join("");
  }

  function updateStats(stats) {
    const nowMs = Date.now();
    const cutoff24h = nowMs - 24 * 3600 * 1000;

    const total = state.allItems.length;
    const kev = state.allItems.filter((i) => i.kev).length;
    const critical = state.allItems.filter((i) => i.severity === "critical").length;
    const high = state.allItems.filter((i) => i.severity === "high").length;
    const last24h = state.allItems.filter((i) => new Date(i.published_at).getTime() >= cutoff24h).length;

    el.kpiTotal.textContent = total.toLocaleString();
    el.kpiKev.textContent = kev.toLocaleString();
    el.kpiCritical.textContent = critical.toLocaleString();
    el.kpiHigh.textContent = high.toLocaleString();
    el.kpi24h.textContent = last24h.toLocaleString();

    el.countAll.textContent = total;
    el.countVuln.textContent = state.allItems.filter((i) => (i.categories || []).includes("vuln_db")).length;
    el.countIntl.textContent = state.allItems.filter((i) => (i.categories || []).includes("intl_news")).length;
    el.countCn.textContent = state.allItems.filter((i) => (i.categories || []).includes("cn_sec")).length;
    el.countBreach.textContent = state.allItems.filter((i) => (i.categories || []).includes("data_breach")).length;

    const countByReg = (reg) => state.allItems.filter((i) => (i.regions || []).includes(reg)).length;
    const specificCount = state.allItems.filter((i) => !(i.regions || []).includes("GLOBAL")).length;
    el.regCountAll.textContent = total;
    el.regCountSpecific.textContent = specificCount;
    el.regCountCN.textContent = countByReg("CN");
    el.regCountNA.textContent = countByReg("NA");
    el.regCountEU.textContent = countByReg("EU");
    el.regCountJPKR.textContent = countByReg("JP_KR");
    el.regCountAPAC.textContent = countByReg("APAC");
    el.regCountOTHER.textContent = countByReg("OTHER");
    el.regCountGLOBAL.textContent = countByReg("GLOBAL");

    const okCount = stats?.sources_ok ?? state.sources.filter((s) => s.status === "ok").length;
    const totalSources = stats?.sources_total ?? state.sources.length;
    el.sourceHealthText.textContent = `${okCount}/${totalSources} 情报源在线`;

    if (state.generatedAt) {
      el.updatedMeta.textContent = `最近抓取: ${formatFullTime(state.generatedAt)} (${formatRelativeTime(state.generatedAt)})`;
    }
    el.starredCount.textContent = String(state.starred.size);
  }

  function isDefaultFilterState() {
    return (
      state.category === "all" &&
      state.severity === "all" &&
      state.region === "all" &&
      state.country === "all" &&
      state.source === "all" &&
      state.timeRange === "all" &&
      state.tag === "all" &&
      state.query.trim() === ""
    );
  }

  function applyFilters(resetPagination = true) {
    if (resetPagination) {
      state.visibleCount = PAGE_SIZE;
    }

    const q = state.query.trim().toLowerCase();
    const nowMs = Date.now();
    const timeWindows = {
      "24h": 24 * 3600 * 1000,
      "3d": 3 * 24 * 3600 * 1000,
      "7d": 7 * 24 * 3600 * 1000,
      "30d": 30 * 24 * 3600 * 1000,
    };
    const cutoffMs = timeWindows[state.timeRange] ? nowMs - timeWindows[state.timeRange] : null;

    const filtered = state.allItems.filter((item) => {
      if (state.category !== "all" && !(item.categories || []).includes(state.category)) {
        return false;
      }

      if (state.severity === "kev" && !item.kev) return false;
      if (state.severity === "critical_high" && item.severity !== "critical" && item.severity !== "high") return false;
      if (
        ["critical", "high", "medium", "low", "info"].includes(state.severity) &&
        item.severity !== state.severity
      ) {
        return false;
      }

      if (state.region === "SPECIFIC") {
        if ((item.regions || []).includes("GLOBAL")) return false;
      } else if (state.region !== "all") {
        if (!(item.regions || []).includes(state.region)) return false;
      }

      if (state.country !== "all") {
        if (!(item.countries || []).includes(state.country)) return false;
      }

      if (state.source !== "all" && item.source_id !== state.source) {
        return false;
      }

      if (cutoffMs !== null) {
        const pubMs = new Date(item.published_at).getTime();
        if (Number.isNaN(pubMs) || pubMs < cutoffMs) return false;
      }

      if (state.tag === "__starred__") {
        if (!state.starred.has(item.id)) return false;
      } else if (state.tag !== "all") {
        if (!(item.tags || []).includes(state.tag)) return false;
      }

      if (q) {
        const hay = [
          item.title,
          item.summary,
          item.source_name,
          item.vendor,
          ...(item.countries || []),
          ...(item.cves || []),
          ...(item.tags || []),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }

      return true;
    });

    filtered.sort((a, b) => {
      if (state.sortBy === "kev_first") {
        if (Boolean(b.kev) !== Boolean(a.kev)) return b.kev ? 1 : -1;
      }
      if (state.sortBy === "severity" || state.sortBy === "kev_first") {
        const rankA = SEVERITY_META[a.severity]?.rank ?? 0;
        const rankB = SEVERITY_META[b.severity]?.rank ?? 0;
        if (rankB !== rankA) return rankB - rankA;
        const cvssA = a.cvss ?? -1;
        const cvssB = b.cvss ?? -1;
        if (cvssB !== cvssA) return cvssB - cvssA;
      }
      return String(b.published_at || "").localeCompare(String(a.published_at || ""));
    });

    state.filteredItems = filtered;
    el.resultSummary.textContent = `筛选命中 ${filtered.length} 条情报`;
    el.resetFiltersBtn.classList.toggle("hidden", isDefaultFilterState());
    el.clearSearchBtn.classList.toggle("hidden", q.length === 0);

    renderFeedList();
  }

  function renderGeoBadges(item) {
    return (item.countries || [])
      .slice(0, 2)
      .map((c) => {
        if (c === "🌐 全球通用") {
          return `<span class="badge badge-geo-global">${escapeHtml(c)}</span>`;
        }
        return `<span class="badge badge-geo-specific" data-country="${escapeHtml(c)}" title="点击筛选 ${escapeHtml(c)} 相关情报">${escapeHtml(c)}</span>`;
      })
      .join("");
  }

  function renderSeverityBadge(item) {
    const sev = SEVERITY_META[item.severity] || SEVERITY_META.info;
    const cvssText = typeof item.cvss === "number" ? ` · ${item.cvss.toFixed(1)}` : "";
    const badges = [];
    if (item.kev) {
      badges.push(`<span class="badge badge-kev">🔥 在野利用 KEV</span>`);
    }
    badges.push(`<span class="badge ${sev.cls}">${sev.label}${cvssText}</span>`);
    return badges.join("");
  }

  function renderFeedList() {
    el.feedContainer.className = state.viewMode === "compact" ? "feed-compact" : "feed-grid";

    if (state.filteredItems.length === 0) {
      el.feedContainer.innerHTML = `
        <div class="empty-state">
          <div style="font-size:2rem;margin-bottom:8px;">🛡️</div>
          <div>当前筛选条件下没有匹配的安全情报</div>
          <div style="margin-top:10px;">
            <button type="button" class="btn btn-ghost" id="emptyResetBtn">清空筛选条件</button>
          </div>
        </div>
      `;
      const btn = document.getElementById("emptyResetBtn");
      if (btn) btn.addEventListener("click", resetAllFilters);
      el.loadMoreWrap.classList.add("hidden");
      return;
    }

    const slice = state.filteredItems.slice(0, state.visibleCount);
    el.feedContainer.innerHTML = slice
      .map((item) => {
        const isStarred = state.starred.has(item.id);
        const cveHtml = (item.cves || [])
          .slice(0, 2)
          .map((c) => `<span class="cve-pill" data-cve="${escapeHtml(c)}">${escapeHtml(c)}</span>`)
          .join("");
        const tagHtml = (item.tags || [])
          .slice(0, 3)
          .map((t) => `<span class="mini-tag">${escapeHtml(t)}</span>`)
          .join("");

        return `
          <article
            class="intel-card ${item.kev ? "is-kev" : ""} sev-border-${escapeHtml(item.severity || "info")}"
            data-item-id="${escapeHtml(item.id)}"
          >
            <div>
              <div class="card-top">
                <div class="badge-row">
                  ${renderSeverityBadge(item)}
                  ${renderGeoBadges(item)}
                  <span class="badge badge-source">${escapeHtml(item.source_name)}</span>
                </div>
                <button
                  type="button"
                  class="star-btn ${isStarred ? "starred" : ""}"
                  data-star-id="${escapeHtml(item.id)}"
                  title="${isStarred ? "取消收藏" : "收藏此条情报"}"
                >${isStarred ? "★" : "☆"}</button>
              </div>
              <h2 class="card-title" style="margin-top:9px;">${escapeHtml(item.title)}</h2>
              <p class="card-summary" style="margin-top:6px;">${escapeHtml(item.summary)}</p>
            </div>

            <div class="card-bottom">
              <div class="card-tags">
                ${cveHtml}
                ${tagHtml}
              </div>
              <time class="card-time" datetime="${escapeHtml(item.published_at)}" title="${escapeHtml(formatFullTime(item.published_at))}">
                ${escapeHtml(formatRelativeTime(item.published_at))}
              </time>
            </div>
          </article>
        `;
      })
      .join("");

    if (state.filteredItems.length > state.visibleCount) {
      const remain = state.filteredItems.length - state.visibleCount;
      el.loadMoreBtn.textContent = `加载更多情报 (剩余 ${remain} 条)`;
      el.loadMoreWrap.classList.remove("hidden");
    } else {
      el.loadMoreWrap.classList.add("hidden");
    }
  }

  function updateDrawerStarBtn(itemId) {
    const starred = state.starred.has(itemId);
    el.drawerStarBtn.textContent = starred ? "★ 已收藏" : "☆ 加入收藏";
  }

  function openDetailDrawer(itemId) {
    const item = state.allItems.find((i) => i.id === itemId);
    if (!item) return;
    state.activeDrawerId = itemId;

    el.drawerBadges.innerHTML = `
      ${renderSeverityBadge(item)}
      ${renderGeoBadges(item)}
      <span class="badge badge-source">${escapeHtml(item.source_name)}</span>
    `;
    el.drawerTitle.textContent = item.title;

    const catsText = (item.categories || []).map((c) => CATEGORY_LABELS[c] || c).join(" / ");
    const countriesText = (item.countries || []).join("、");
    const vendorBit = item.vendor ? `<span>🎯 涉及对象: <strong>${escapeHtml(item.vendor)}</strong></span>` : "";
    el.drawerMeta.innerHTML = `
      <span>🕒 发布时间: ${escapeHtml(formatFullTime(item.published_at))}</span>
      <span>🌍 影响国家/地区: <strong>${escapeHtml(countriesText)}</strong></span>
      <span>📂 分类: ${escapeHtml(catsText)}</span>
      ${vendorBit}
    `;

    if (typeof item.cvss === "number") {
      const pct = Math.min(100, Math.max(5, item.cvss * 10));
      const color =
        item.cvss >= 9 ? "var(--sev-critical)" : item.cvss >= 7 ? "var(--sev-high)" : "var(--sev-medium)";
      el.drawerCvssBox.innerHTML = `
        <div style="display:flex;justify-content:space-between;font-size:0.84rem;font-weight:700;">
          <span>CVSS 基准评分: ${item.cvss.toFixed(1)} / 10.0</span>
          <span style="color:var(--text-muted);font-weight:500;font-size:0.75rem;">${escapeHtml(item.cvss_vector || "")}</span>
        </div>
        <div class="cvss-bar-track">
          <div class="cvss-bar-fill" style="width:${pct}%;background:${color};"></div>
        </div>
      `;
      el.drawerCvssBox.classList.remove("hidden");
    } else {
      el.drawerCvssBox.classList.add("hidden");
    }

    el.drawerSummary.textContent = item.summary || item.title;

    if (item.cves && item.cves.length > 0) {
      el.drawerCves.innerHTML = item.cves
        .map(
          (cve) => `
          <div class="cve-link-row">
            <span class="cve-pill">${escapeHtml(cve)}</span>
            <div class="cve-ext-btns">
              <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}" target="_blank" rel="noopener noreferrer">NVD 官方详情 ↗</a>
              <a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(cve)}" target="_blank" rel="noopener noreferrer">CVE.org 记录 ↗</a>
            </div>
          </div>
        `
        )
        .join("");
      el.drawerCveSection.classList.remove("hidden");
    } else {
      el.drawerCveSection.classList.add("hidden");
    }

    if (item.tags && item.tags.length > 0) {
      el.drawerTags.innerHTML = item.tags
        .map((t) => `<span class="mini-tag" style="font-size:0.78rem;padding:3px 9px;">${escapeHtml(t)}</span>`)
        .join("");
      el.drawerTagSection.classList.remove("hidden");
    } else {
      el.drawerTagSection.classList.add("hidden");
    }

    updateDrawerStarBtn(item.id);
    el.drawerOriginLink.href = item.url || "#";

    el.drawerBackdrop.classList.remove("hidden");
    el.detailDrawer.classList.remove("hidden");
  }

  function closeDetailDrawer() {
    state.activeDrawerId = null;
    el.drawerBackdrop.classList.add("hidden");
    el.detailDrawer.classList.add("hidden");
  }

  function resetAllFilters() {
    state.category = "all";
    state.severity = "all";
    state.region = "all";
    state.country = "all";
    state.source = "all";
    state.timeRange = "all";
    state.tag = "all";
    state.query = "";

    el.searchInput.value = "";
    el.severitySelect.value = "all";
    el.countrySelect.value = "all";
    el.sourceSelect.value = "all";
    el.timeSelect.value = "all";

    document.querySelectorAll(".cat-tab").forEach((b) => b.classList.toggle("active", b.dataset.category === "all"));
    document.querySelectorAll(".r-chip").forEach((b) => b.classList.toggle("active", b.dataset.region === "all"));
    document.querySelectorAll(".chip").forEach((b) => b.classList.toggle("active", b.dataset.tag === "all"));
    document.querySelectorAll(".kpi-card").forEach((b) => b.classList.toggle("active-kpi", b.dataset.kpi === "all"));

    applyFilters(true);
  }

  function exportFilteredCsv() {
    if (!state.filteredItems.length) return;
    const headers = ["发布时间", "影响国家/地区", "严重等级", "在野利用(KEV)", "CVSS", "来源", "CVE编号", "标题", "原文链接"];
    const rows = state.filteredItems.map((i) => [
      formatFullTime(i.published_at),
      (i.countries || []).join("; "),
      i.severity,
      i.kev ? "是" : "否",
      i.cvss ?? "",
      i.source_name,
      (i.cves || []).join("; "),
      i.title,
      i.url,
    ]);
    const csvContent =
      "\uFEFF" +
      [headers, ...rows]
        .map((r) => r.map((cell) => `"${String(cell ?? "").replace(/"/g, '""')}"`).join(","))
        .join("\r\n");

    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `secpulse-intel-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function bindEvents() {
    // Theme toggle
    el.themeToggleBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try {
        localStorage.setItem(STORAGE_THEME_KEY, next);
      } catch (_) {}
      syncThemeButton();
    });

    // Export CSV
    el.exportCsvBtn.addEventListener("click", exportFilteredCsv);

    // KPI quick filter cards
    document.querySelectorAll(".kpi-card").forEach((card) => {
      card.addEventListener("click", () => {
        const kpi = card.dataset.kpi;
        document.querySelectorAll(".kpi-card").forEach((c) => c.classList.toggle("active-kpi", c === card));

        state.severity = "all";
        state.timeRange = "all";
        if (kpi === "kev") state.severity = "kev";
        if (kpi === "critical") state.severity = "critical";
        if (kpi === "high") state.severity = "high";
        if (kpi === "24h") state.timeRange = "24h";

        el.severitySelect.value = state.severity;
        el.timeSelect.value = state.timeRange;
        applyFilters(true);
      });
    });

    // Category tabs
    document.querySelectorAll(".cat-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.category = tab.dataset.category || "all";
        document.querySelectorAll(".cat-tab").forEach((t) => t.classList.toggle("active", t === tab));
        applyFilters(true);
      });
    });

    // Search input + '/' shortcut
    el.searchInput.addEventListener("input", () => {
      state.query = el.searchInput.value;
      applyFilters(true);
    });

    el.clearSearchBtn.addEventListener("click", () => {
      state.query = "";
      el.searchInput.value = "";
      applyFilters(true);
      el.searchInput.focus();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && document.activeElement !== el.searchInput) {
        e.preventDefault();
        el.searchInput.focus();
      } else if (e.key === "Escape") {
        closeDetailDrawer();
        el.sourceModalBackdrop.classList.add("hidden");
      }
    });

    // Selects
    el.severitySelect.addEventListener("change", () => {
      state.severity = el.severitySelect.value;
      applyFilters(true);
    });
    el.countrySelect.addEventListener("change", () => {
      state.country = el.countrySelect.value;
      applyFilters(true);
    });
    el.sourceSelect.addEventListener("change", () => {
      state.source = el.sourceSelect.value;
      applyFilters(true);
    });
    el.timeSelect.addEventListener("change", () => {
      state.timeRange = el.timeSelect.value;
      applyFilters(true);
    });
    el.sortSelect.addEventListener("change", () => {
      state.sortBy = el.sortSelect.value;
      applyFilters(true);
    });

    // Region chips
    el.regionChips.addEventListener("click", (e) => {
      const chip = e.target.closest(".r-chip");
      if (!chip) return;
      state.region = chip.dataset.region || "all";
      state.country = "all";
      el.countrySelect.value = "all";
      document.querySelectorAll(".r-chip").forEach((c) => c.classList.toggle("active", c === chip));
      applyFilters(true);
    });

    // Topic chips
    el.topicChips.addEventListener("click", (e) => {
      const chip = e.target.closest(".chip");
      if (!chip) return;
      state.tag = chip.dataset.tag || "all";
      document.querySelectorAll(".chip").forEach((c) => c.classList.toggle("active", c === chip));
      applyFilters(true);
    });

    // View mode switch
    document.querySelectorAll(".view-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.viewMode = btn.dataset.view || "grid";
        document.querySelectorAll(".view-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderFeedList();
      });
    });

    el.resetFiltersBtn.addEventListener("click", resetAllFilters);

    el.loadMoreBtn.addEventListener("click", () => {
      state.visibleCount += PAGE_SIZE;
      renderFeedList();
    });

    // Card click delegation (Star, CVE pill, or Open Drawer)
    el.feedContainer.addEventListener("click", (e) => {
      const starBtn = e.target.closest("[data-star-id]");
      if (starBtn) {
        e.stopPropagation();
        toggleStar(starBtn.dataset.starId);
        return;
      }

      const countryPill = e.target.closest("[data-country]");
      if (countryPill) {
        e.stopPropagation();
        const pickedCountry = countryPill.dataset.country;
        state.country = pickedCountry;
        el.countrySelect.value = pickedCountry;
        applyFilters(true);
        return;
      }

      const cvePill = e.target.closest("[data-cve]");
      if (cvePill) {
        e.stopPropagation();
        const cve = cvePill.dataset.cve;
        el.searchInput.value = cve;
        state.query = cve;
        applyFilters(true);
        return;
      }

      const card = e.target.closest("[data-item-id]");
      if (card) {
        openDetailDrawer(card.dataset.itemId);
      }
    });

    // Drawer controls
    el.closeDrawerBtn.addEventListener("click", closeDetailDrawer);
    el.drawerBackdrop.addEventListener("click", closeDetailDrawer);
    el.drawerStarBtn.addEventListener("click", () => {
      if (state.activeDrawerId) toggleStar(state.activeDrawerId);
    });

    // Source modal controls
    const openSourceModal = () => el.sourceModalBackdrop.classList.remove("hidden");
    el.sourceStatusBtn.addEventListener("click", openSourceModal);
    el.footerSourceBtn.addEventListener("click", openSourceModal);
    el.closeSourceModalBtn.addEventListener("click", () => el.sourceModalBackdrop.classList.add("hidden"));
    el.sourceModalBackdrop.addEventListener("click", (e) => {
      if (e.target === el.sourceModalBackdrop) {
        el.sourceModalBackdrop.classList.add("hidden");
      }
      const picked = e.target.closest("[data-source-pick]");
      if (picked) {
        state.source = picked.dataset.sourcePick;
        el.sourceSelect.value = state.source;
        el.sourceModalBackdrop.classList.add("hidden");
        applyFilters(true);
      }
    });
  }

  async function init() {
    syncThemeButton();
    bindEvents();

    try {
      const resp = await fetch(`./data/feeds.json?t=${Date.now()}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();

      state.allItems = Array.isArray(data.items) ? data.items : [];
      state.allItems.forEach(normalizeItemGeo);
      state.sources = Array.isArray(data.sources) ? data.sources : [];
      state.generatedAt = data.generated_at || null;

      populateSourcesDropdown();
      populateCountriesDropdown();
      renderSourceModal();
      updateStats(data.stats);
      applyFilters(true);
    } catch (err) {
      el.feedContainer.innerHTML = `
        <div class="empty-state">
          <div style="font-size:2rem;margin-bottom:8px;">⚠️</div>
          <div>未能加载 <code>./data/feeds.json</code> (${escapeHtml(err.message)})</div>
          <p style="font-size:0.83rem;color:var(--text-muted);max-width:520px;margin:10px auto 0;">
            如果是本地查看，请通过 HTTP 服务打开（例如双击目录中的 <code>start_local.bat</code>），不要直接用 <code>file://</code> 协议打开 HTML；部署到 GitHub Pages 后即可直接访问。
          </p>
        </div>
      `;
    }
  }

  init();
})();
