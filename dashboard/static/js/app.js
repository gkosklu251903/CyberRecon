(function () {
  "use strict";

  const THEME_KEY = "cyberrecon-theme";
  const TERMINAL_STAGES = new Set(["done", "failed", "cancelled"]);

  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved) {
      document.documentElement.setAttribute("data-theme", saved);
    }
    const toggle = document.getElementById("theme-toggle");
    if (!toggle) return;
    toggle.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      const isDark =
        current === "dark" ||
        (!current && window.matchMedia("(prefers-color-scheme: dark)").matches);
      const next = isDark ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem(THEME_KEY, next);
    });
  }

  function wsUrl(path) {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${protocol}//${window.location.host}${path}`;
  }

  function connectProgress(scanId, onUpdate, onTerminal) {
    let socket;
    try {
      socket = new WebSocket(wsUrl(`/ws/scan/${scanId}`));
    } catch (err) {
      return;
    }
    socket.onmessage = (event) => {
      const payload = JSON.parse(event.data);
      onUpdate(payload);
      if (TERMINAL_STAGES.has(payload.stage)) {
        socket.close();
        if (onTerminal) onTerminal(payload);
      }
    };
    socket.onerror = () => socket.close();
  }

  function initProgressWidgets() {
    document.querySelectorAll("[data-scan-progress]").forEach((el) => {
      const scanId = el.getAttribute("data-scan-progress");
      const fill = el.querySelector(".fill");
      const label = el.querySelector(".progress-label");
      connectProgress(
        scanId,
        (payload) => {
          if (fill) fill.style.width = `${payload.percent || 0}%`;
          if (label) label.textContent = `${payload.label || payload.stage} (${payload.percent || 0}%)`;
        },
        () => {
          const reloadOnFinish = el.getAttribute("data-reload-on-finish");
          if (reloadOnFinish === "true") {
            window.location.reload();
          }
        }
      );
    });
  }

  function initNewScanForm() {
    const form = document.getElementById("new-scan-form");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const submitBtn = form.querySelector("button[type=submit]");
      const errorBox = document.getElementById("new-scan-error");
      if (errorBox) errorBox.textContent = "";
      const formData = new FormData(form);
      const payload = {
        target: formData.get("target"),
        profile: formData.get("profile") || null,
        ports: formData.get("ports") || null,
        port_range: formData.get("port_range") || null,
      };
      if (submitBtn) submitBtn.disabled = true;
      try {
        const response = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!response.ok) {
          const detail = await response.json().catch(() => ({}));
          throw new Error(detail.detail || `Request failed (${response.status})`);
        }
        const data = await response.json();
        window.location.href = `/scan/${data.id}`;
      } catch (err) {
        if (errorBox) errorBox.textContent = err.message;
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  function initStopButtons() {
    document.querySelectorAll("[data-stop-scan]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const scanId = btn.getAttribute("data-stop-scan");
        btn.disabled = true;
        try {
          await fetch(`/api/scan/${scanId}`, { method: "DELETE" });
          window.location.reload();
        } catch (err) {
          btn.disabled = false;
        }
      });
    });
    document.querySelectorAll("[data-delete-scan]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!confirm("Remove this scan from history?")) return;
        const scanId = btn.getAttribute("data-delete-scan");
        await fetch(`/api/scan/${scanId}`, { method: "DELETE" });
        window.location.reload();
      });
    });
  }

  function initSearch() {
    const input = document.querySelector("[data-search-input]");
    if (!input) return;
    const targetSelector = input.getAttribute("data-search-input");
    const rows = document.querySelectorAll(`${targetSelector} tbody tr`);
    input.addEventListener("input", () => {
      const query = input.value.trim().toLowerCase();
      rows.forEach((row) => {
        const haystack = row.getAttribute("data-search") || row.textContent;
        row.style.display = haystack.toLowerCase().includes(query) ? "" : "none";
      });
    });
  }

  function initSeverityFilter() {
    const chips = document.querySelectorAll("[data-severity-filter]");
    if (!chips.length) return;
    const rows = document.querySelectorAll("[data-finding-severity]");
    chips.forEach((chip) => {
      chip.addEventListener("click", () => {
        chips.forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        const severity = chip.getAttribute("data-severity-filter");
        rows.forEach((row) => {
          const rowSeverity = row.getAttribute("data-finding-severity");
          row.style.display = severity === "All" || rowSeverity === severity ? "" : "none";
        });
      });
    });
  }

  function initSettingsForm() {
    const form = document.getElementById("settings-form");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const formData = new FormData(form);
      const payload = {
        threads: parseInt(formData.get("threads"), 10),
        timeout: parseFloat(formData.get("timeout")),
        default_report_format: formData.get("default_report_format"),
        theme_default: formData.get("theme_default"),
      };
      const status = document.getElementById("settings-status");
      await fetch("/api/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (status) {
        status.textContent = "Saved.";
        setTimeout(() => (status.textContent = ""), 2000);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initProgressWidgets();
    initNewScanForm();
    initStopButtons();
    initSearch();
    initSeverityFilter();
    initSettingsForm();
  });
})();
