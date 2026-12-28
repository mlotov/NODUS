import "./styles.css";
import { api, type Dashboard, type DiagItem, type StrategyInfo } from "./api";
import { check } from "@tauri-apps/plugin-updater";

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("#app not found");

app.innerHTML = `
  <header class="topbar">
    <div class="brand"><img class="brand-icon" src="/icon.png" alt="" /><span>NODUS</span></div>
    <nav class="tabs" id="tabs">
      <button data-tab="dashboard" class="active"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>Обзор</button>
      <button data-tab="zapret"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 6v6c0 5 3.5 9.5 8 10 4.5-.5 8-5 8-10V6l-8-4z"/></svg>Zapret</button>
      <button data-tab="telegram"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4 20-7z"/></svg>Telegram</button>
      <button data-tab="logs"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h16M4 18h10"/></svg>Журналы</button>
      <button data-tab="settings"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>Настройки</button>
    </nav>
    <div class="topbar-spacer"></div>
  </header>

  <main>
    <section data-view="dashboard">
      <div class="cards">
        <div class="card">
          <h2>Zapret <span class="hint">(YouTube / Discord)</span></h2>
          <p class="status-row"><span id="zapret-dot" class="dot"></span> <span id="zapret-state">—</span></p>
          <p class="muted" id="zapret-detail"></p>
          <p class="muted small" id="zapret-strategy"></p>
          <div class="row card-actions">
            <button id="zapret-toggle" class="btn-ghost">Вкл / выкл</button>
            <button id="zapret-refresh">Обновить статус</button>
          </div>
        </div>
        <div class="card">
          <h2>Telegram Proxy</h2>
          <p class="status-row"><span id="tg-dot" class="dot"></span> <span id="tg-state">—</span> <label class="check"><input type="checkbox" id="tg-enabled" /> включён</label></p>
          <p class="muted" id="tg-endpoint"></p>
          <p class="muted small" id="tg-stats"></p>
          <div class="row card-actions">
            <button id="tg-copy" class="btn-ghost">Скопировать ссылку</button>
            <button id="tg-open" class="btn-ghost">Открыть в Telegram</button>
          </div>
        </div>
      </div>
    </section>

    <section data-view="zapret" hidden>
      <div class="view-head"><h2>Zapret</h2></div>
      <div class="card">
        <p class="muted small" id="zapret-platform-note"></p>
        <label class="field">Стратегия <select id="strategy-select"></select></label>
        <div class="grid2">
          <label class="field">Game Filter
            <select id="game-filter-mode">
              <option value="disabled">disabled</option>
              <option value="all">all (TCP + UDP)</option>
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
            </select>
          </label>
          <label class="field">IPSet Filter
            <select id="ipset-mode">
              <option value="loaded">loaded</option>
              <option value="none">none</option>
              <option value="any">any</option>
            </select>
          </label>
          <label class="field">TCP диапазон
            <input id="game-tcp-range" type="text" placeholder="1024-65535" />
          </label>
          <label class="field">UDP диапазон
            <input id="game-udp-range" type="text" placeholder="1024-65535" />
          </label>
          <label class="field">YouTube WS
            <select id="youtube-ws-mode">
              <option value="ws-disorder">ws-disorder</option>
              <option value="disabled">disabled</option>
              <option value="ws-fake">ws-fake</option>
              <option value="ws-disorder2">ws-disorder2</option>
            </select>
          </label>
          <p class="muted small">Смена стратегии/опций требует пересоздания службы (UAC один раз на действие).</p>
        </div>
        <div class="row card-actions zapret-actions">
          <button id="zapret-remove" class="btn-danger">Удалить службу</button>
          <button id="zapret-apply" class="btn-primary">Применить и перезапустить службу</button>
        </div>
      </div>
      <div class="card" id="zapret-component">
        <div class="card-head">
          <h2>Компонент Zapret</h2>
          <button id="zc-open-dir" class="btn-ghost">Открыть папку zapret</button>
        </div>
        <p class="muted small" id="zc-versions">—</p>
        <p class="muted small path" id="zc-current-dir"></p>
        <p class="muted small" id="zc-status"></p>
        <p class="muted small progress-line" id="zc-progress"></p>
        <div class="row component-actions">
          <button id="zc-check" class="btn-ghost">Проверить обновления</button>
          <button id="zc-rollback" class="btn-ghost" hidden>Откатить на предыдущую версию</button>
          <button id="zc-apply" class="btn-primary" hidden>Обновить</button>
        </div>
        <div class="row component-secondary">
          <button id="zc-ipset" class="btn-ghost">Обновить IPSet</button>
          <button id="zc-hosts" class="btn-ghost">Проверить hosts</button>
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <h2>Диагностика</h2>
          <button id="diag-run" class="btn-ghost">Диагностика</button>
        </div>
        <ul id="diag-list" class="diag"></ul>
      </div>
    </section>

    <section data-view="telegram" hidden>
      <div class="view-head"><h2>Telegram Proxy</h2></div>
      <div class="card">
        <div class="host-port-row">
          <label class="field">Хост <input id="tg-host" type="text" /></label>
          <label class="field">Порт <input id="tg-port" type="number" min="1" max="65535" /></label>
        </div>
        <label class="field">Секрет
          <span class="row-inline">
            <input id="tg-secret" type="password" />
            <button id="tg-secret-show" type="button" class="btn-ghost">Показать</button>
            <button id="tg-secret-gen" type="button" class="btn-ghost">Сгенерировать новый</button>
          </span>
        </label>
        <label class="field field-narrow">Размер пула <input id="tg-pool" type="number" min="0" max="32" /></label>
        <p class="muted small path" id="tg-link-preview"></p>
      </div>
      <details>
        <summary>Расширенные</summary>
        <div class="check-grid">
          <label class="check"><input type="checkbox" id="tg-cf" /> CF-proxy fallback</label>
          <label class="check"><input type="checkbox" id="tg-h2" /> H2 для медиа</label>
          <label class="check"><input type="checkbox" id="tg-insecure" /> Не-безопасный режим (порт 80)</label>
          <label class="check"><input type="checkbox" id="tg-testdc" /> force-test-dc</label>
          <label class="check"><input type="checkbox" id="tg-pp" /> PROXY protocol</label>
          <label class="field">Fake TLS домен <input id="tg-faketls" type="text" placeholder="example.com" /></label>
        </div>
        <label class="field">DC-редиректы (строки DC:IP)
          <textarea id="tg-dc-redirects" rows="3" placeholder="2:149.154.167.220"></textarea>
        </label>
        <div class="grid2">
          <label class="field">CF-proxy домены пользователя
            <textarea id="tg-cf-domains" rows="2"></textarea>
          </label>
          <label class="field">CF-воркеры
            <textarea id="tg-cf-workers" rows="2"></textarea>
          </label>
        </div>
      </details>
      <div class="row section-actions">
        <p class="muted small" id="tg-stats-full"></p>
        <button id="tg-save" class="btn-primary">Сохранить настройки</button>
      </div>
    </section>

    <section data-view="logs" hidden>
      <div class="view-head">
        <h2>Журналы</h2>
        <div class="row">
          <button id="logs-refresh" class="btn-ghost">Обновить</button>
          <button id="logs-export" class="btn-ghost">Экспорт</button>
        </div>
      </div>
      <pre id="logs" class="logs"></pre>
    </section>

    <section data-view="settings" hidden>
      <div class="view-head"><h2>Настройки</h2></div>
      <div class="settings-grid">
        <div class="card">
          <h2>Запуск</h2>
          <div class="check-list">
            <label class="check"><input type="checkbox" id="autostart" /> Автозапуск приложения</label>
            <label class="check"><input type="checkbox" id="set-tg-start" /> Запускать TG-прокси при старте</label>
            <label class="check"><input type="checkbox" id="set-zapret-start" /> Запускать службу zapret при старте</label>
            <label class="check"><input type="checkbox" id="set-stop-zapret" /> Останавливать службу zapret при выходе</label>
          </div>
        </div>
        <div class="card">
          <h2>Обновления</h2>
          <label class="check"><input type="checkbox" id="set-check-updates" /> Проверять обновления при старте</label>
          <label class="field">Источник обновлений zapret
            <select id="set-update-source">
              <option value="upstream-direct">Напрямую с upstream (экспертный)</option>
              <option value="signed">Подписанный манифест NODUS</option>
            </select>
          </label>
          <div class="row card-actions">
            <button id="app-update-check" class="btn-ghost">Проверить обновления приложения</button>
          </div>
        </div>
      </div>
      <div class="row section-actions">
        <p class="muted small" id="settings-info"></p>
        <button id="settings-save" class="btn-primary">Сохранить</button>
      </div>
    </section>
  </main>

  <footer id="statusbar" class="statusbar">
    <span id="statusbar-text">готов</span>
    <span id="statusbar-versions" class="statusbar-versions"></span>
  </footer>
`;

const statusbar = document.querySelector<HTMLElement>("#statusbar")!;
const statusbarText = document.querySelector<HTMLElement>("#statusbar-text")!;
function setStatus(text: string) {
  statusbarText.textContent = text;
}

let current: Dashboard | null = null;
let strategies: StrategyInfo[] = [];
let appUpdateChecked = false;
let dirtyZapret = false;
let dirtyTg = false;
let dirtySettings = false;

function el<T extends HTMLElement>(sel: string): T {
  return document.querySelector<T>(sel)!;
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

async function refresh() {
  try {
    const d: Dashboard = await api.getDashboard();
    current = d;

    const zapretDot = el("#zapret-dot");
    zapretDot.className = "dot " + (d.zapret.service_state === "running" ? "on" : d.zapret.service_state === "error" ? "err" : "");
    const zapretStateEl = el<HTMLElement>("#zapret-state");
    const zapretState =
      d.zapret.service_state === "running" ? "служба запущена" : d.zapret.service_state === "stopped" ? "служба остановлена" : d.zapret.service_state === "not_installed" ? "служба не установлена" : "ошибка";
    zapretStateEl.textContent = zapretState;
    zapretStateEl.className = "status-text " + (d.zapret.service_state === "running" ? "is-on" : d.zapret.service_state === "error" ? "is-err" : "is-off");
    el("#zapret-detail").textContent = d.zapret.detail;
    el("#zapret-strategy").textContent = d.zapret.strategy_id ? `стратегия: ${d.zapret.strategy_id}` : "стратегия не выбрана";

    el("#tg-dot").className = "dot " + (d.tg.running ? "on" : "");
    const tgStateEl = el<HTMLElement>("#tg-state");
    tgStateEl.textContent = d.tg.running ? "работает" : "выключен";
    tgStateEl.className = "status-text " + (d.tg.running ? "is-on" : "is-off");
    el("#tg-endpoint").textContent = `${d.tg.host}:${d.tg.port}`;
    el("#tg-stats").textContent = d.tg.stats_summary ?? "";
    el<HTMLInputElement>("#tg-enabled").checked = d.tg.running;

    const sbv = document.querySelector<HTMLElement>("#statusbar-versions");
    if (sbv) sbv.textContent = `NODUS ${d.app_version} · zapret ${d.zapret_assets_version ?? "—"}`;
    el<HTMLInputElement>("#autostart").checked = d.config.autostart;

    el("#zapret-platform-note").textContent = d.features.windows_service
      ? "Windows: служба NodusZapret + winws2/WinDivert, стратегии из strategies.json."
      : "zapret доступен только на Windows.";

    // Несохранённые правки форм не затираем фоновыми refresh (после тоглов и т.п.).
    if (!dirtyZapret) {
      el<HTMLSelectElement>("#game-filter-mode").value = d.config.game_filter_mode;
      el<HTMLSelectElement>("#ipset-mode").value = d.config.ipset_filter_mode;
      el<HTMLSelectElement>("#youtube-ws-mode").value = d.config.youtube_ws_mode;
      el<HTMLInputElement>("#game-tcp-range").value = d.config.game_filter_tcp_range;
      el<HTMLInputElement>("#game-udp-range").value = d.config.game_filter_udp_range;
    }

    if (!dirtyTg) {
      el<HTMLInputElement>("#tg-host").value = d.config.tg.host;
      el<HTMLInputElement>("#tg-port").value = String(d.config.tg.port);
      el<HTMLInputElement>("#tg-secret").value = d.config.tg.secret;
      el<HTMLInputElement>("#tg-pool").value = String(d.config.tg.pool_size);
      el<HTMLInputElement>("#tg-cf").checked = d.config.tg.fallback_cfproxy;
      el<HTMLInputElement>("#tg-h2").checked = d.config.tg.cfproxy_h2_media;
      el<HTMLInputElement>("#tg-insecure").checked = d.config.tg.disable_secure;
      el<HTMLInputElement>("#tg-testdc").checked = d.config.tg.force_test_dc;
      el<HTMLInputElement>("#tg-pp").checked = d.config.tg.proxy_protocol;
      el<HTMLInputElement>("#tg-faketls").value = d.config.tg.fake_tls_domain;
      el<HTMLTextAreaElement>("#tg-dc-redirects").value = d.config.tg.dc_redirects.join("\n");
      el<HTMLTextAreaElement>("#tg-cf-domains").value = d.config.tg.cfproxy_user_domains.join("\n");
      el<HTMLTextAreaElement>("#tg-cf-workers").value = d.config.tg.cfproxy_worker_domains.join("\n");
    }
    el("#tg-link-preview").textContent = d.tg.link;
    el("#tg-link-preview").title = d.tg.link;

    if (!dirtySettings) {
      el<HTMLInputElement>("#set-tg-start").checked = d.config.tg_enabled_on_start;
      el<HTMLInputElement>("#set-zapret-start").checked = d.config.zapret_enabled_on_start;
      el<HTMLInputElement>("#set-stop-zapret").checked = d.config.stop_zapret_on_exit;
      el<HTMLInputElement>("#set-check-updates").checked = d.config.check_updates_on_start;
      el<HTMLSelectElement>("#set-update-source").value = d.config.zapret_update_source;
    }

    setStatus("обновлено");
    await loadStrategies();
    if (d.config.check_updates_on_start && !appUpdateChecked) {
      appUpdateChecked = true;
      void checkAppUpdate(false);
    }
  } catch (e) {
    setStatus(`ошибка: ${String(e)}`);
  }
}

async function loadStrategies() {
  try {
    strategies = await api.getStrategies();
    const sel = el<HTMLSelectElement>("#strategy-select");
    const cur = dirtyZapret ? sel.value : (current?.config.zapret_strategy ?? sel.value);
    sel.innerHTML = strategies
      .map((s) => `<option value="${esc(s.id)}">${esc(s.id)}</option>`)
      .join("");
    if (strategies.some((s) => s.id === cur)) sel.value = cur;
  } catch {
    /* ignore */
  }
}

function markDirty(selector: string, skipIds: string[], set: () => void) {
  document.querySelectorAll<HTMLElement>(`${selector} input, ${selector} select, ${selector} textarea`).forEach((node) => {
    if (skipIds.includes(node.id)) return;
    node.addEventListener("input", set);
    node.addEventListener("change", set);
  });
}
markDirty('[data-view="zapret"]', [], () => { dirtyZapret = true; });
markDirty('[data-view="telegram"]', ["tg-enabled"], () => { dirtyTg = true; });
markDirty('[data-view="settings"]', ["autostart"], () => { dirtySettings = true; });

// --- вкладки ---
document.querySelectorAll<HTMLButtonElement>("#tabs button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    document.querySelectorAll<HTMLElement>("[data-view]").forEach((s) => {
      s.hidden = s.dataset.view !== tab;
    });
    if (tab === "logs") void refreshLogs();
  });
});

// --- обзор ---
el("#zapret-refresh").addEventListener("click", () => void refresh());
el("#zapret-toggle").addEventListener("click", async () => {
  try {
    if (current?.zapret.service_state === "running") {
      await api.zapretStopService();
      setStatus("служба остановлена");
    } else {
      await api.zapretStartService();
      setStatus("служба запущена");
    }
  } catch (e) {
    setStatus(String(e));
  }
  await refresh();
});
el("#tg-enabled").addEventListener("change", async (ev) => {
  const enabled = (ev.target as HTMLInputElement).checked;
  try {
    await api.tgSetEnabled(enabled);
    setStatus(enabled ? "TG: прокси запущен" : "TG: прокси остановлен");
  } catch (e) {
    setStatus(`TG: ошибка: ${String(e)}`);
  }
  await refresh();
});
el("#tg-copy").addEventListener("click", async () => {
  try {
    const link = await api.tgGetLink();
    await navigator.clipboard.writeText(link);
    setStatus("Ссылка Telegram скопирована");
  } catch (e) {
    setStatus(`Не удалось скопировать: ${String(e)}`);
  }
});
el("#tg-open").addEventListener("click", async () => {
  try {
    await api.openTgLink();
    setStatus("Открываю ссылку в Telegram");
  } catch (e) {
    setStatus(String(e));
  }
});
el("#autostart").addEventListener("change", async (ev) => {
  const enabled = (ev.target as HTMLInputElement).checked;
  try {
    await api.setAutostart(enabled);
    setStatus(enabled ? "автозапуск включён" : "автозапуск выключен");
  } catch (e) {
    setStatus(String(e));
  }
  await refresh();
});

// --- zapret ---
el("#zapret-apply").addEventListener("click", async () => {
  const strategy = el<HTMLSelectElement>("#strategy-select").value;
  try {
    await api.zapretSetOptions({
      gameFilterMode: el<HTMLSelectElement>("#game-filter-mode").value,
      gameFilterTcpRange: el<HTMLInputElement>("#game-tcp-range").value,
      gameFilterUdpRange: el<HTMLInputElement>("#game-udp-range").value,
      youtubeWsMode: el<HTMLSelectElement>("#youtube-ws-mode").value,
      ipsetFilterMode: el<HTMLSelectElement>("#ipset-mode").value,
    });
    await api.zapretApply(strategy);
    dirtyZapret = false;
    setStatus("стратегия применена");
  } catch (e) {
    setStatus(String(e));
  }
  await refresh();
});
el("#zapret-remove").addEventListener("click", async () => {
  try {
    await api.zapretRemoveService();
    setStatus("служба удалена");
  } catch (e) {
    setStatus(String(e));
  }
  await refresh();
});
el("#diag-run").addEventListener("click", async () => {
  try {
    const items: DiagItem[] = await api.getDiagnostics();
    el("#diag-list").innerHTML = items
      .map((i) => `<li class="${i.ok ? "ok" : "bad"}">${esc(i.name)}: ${esc(i.detail)}</li>`)
      .join("");
  } catch (e) {
    setStatus(String(e));
  }
});

// --- компонент zapret (автообновление) ---
let zcUpdateVersion: string | null = null;

async function refreshComponent() {
  try {
    const info = await api.zapretComponentInfo();
    const cur = info.current;
    const prev = info.previous;
    el("#zc-versions").textContent = cur
      ? `Zapret (Windows): ${cur.version} (${cur.source === "bundled" ? "встроенная" : "загружено"})`
      : "Zapret (Windows): встроенная (2.0.0)";
    el("#zc-current-dir").textContent = info.current_dir ? `Каталог: ${info.current_dir}` : "";
    if (info.current_dir) el("#zc-current-dir").title = el("#zc-current-dir").textContent;
    el<HTMLButtonElement>("#zc-rollback").hidden = !prev;
    if (prev) {
      el("#zc-status").textContent = `Предыдущая версия: ${prev.version}`;
    }
  } catch {
    /* ignore */
  }
}

el("#zc-check").addEventListener("click", async () => {
  el("#zc-status").textContent = "Проверяю…";
  try {
    const res = await api.zapretCheckUpdate();
    if (res.reason) {
      el("#zc-status").textContent = `Ошибка проверки: ${res.reason}`;
    } else if (res.update_available) {
      zcUpdateVersion = res.available_version;
      el("#zc-status").textContent = `Доступно обновление: ${res.available_version}`;
      el<HTMLButtonElement>("#zc-apply").hidden = false;
      el("#zc-apply").textContent = `Обновить до ${res.available_version}`;
    } else {
      zcUpdateVersion = null;
      el("#zc-status").textContent = `Актуально (${res.available_version ?? "?"})`;
      el<HTMLButtonElement>("#zc-apply").hidden = true;
    }
  } catch (e) {
    el("#zc-status").textContent = `Ошибка: ${String(e)}`;
  }
});

el("#zc-apply").addEventListener("click", async () => {
  el("#zc-status").textContent = "Обновляю… Windows запросит права администратора для перезапуска службы";
  try {
    const msg = await api.zapretApplyUpdate(false);
    el("#zc-status").textContent = msg;
    el<HTMLButtonElement>("#zc-apply").hidden = true;
  } catch (e) {
    el("#zc-status").textContent = `Ошибка обновления: ${String(e)}`;
  }
  await refreshComponent();
});

el("#zc-rollback").addEventListener("click", async () => {
  try {
    const msg = await api.zapretRollback();
    el("#zc-status").textContent = msg;
  } catch (e) {
    el("#zc-status").textContent = `Ошибка отката: ${String(e)}`;
  }
  await refreshComponent();
});

el("#zc-ipset").addEventListener("click", async () => {
  el("#zc-status").textContent = "Обновляю IPSet…";
  try {
    const n = await api.zapretUpdateIpset();
    el("#zc-status").textContent = `IPSet обновлён: ${n} строк. Перезапустите службу, чтобы применить.`;
  } catch (e) {
    el("#zc-status").textContent = `IPSet: ${String(e)}`;
  }
});

el("#zc-hosts").addEventListener("click", async () => {
  try {
    const r = await api.zapretCheckHosts();
    el("#zc-status").textContent = `${r.detail} (${r.system_hosts_path})`;
  } catch (e) {
    el("#zc-status").textContent = `hosts: ${String(e)}`;
  }
});

el("#zc-open-dir").addEventListener("click", async () => {
  try {
    const p = await api.openZapretDir();
    setStatus(`Открыта папка: ${p}`);
  } catch (e) {
    setStatus(`Не удалось открыть папку: ${String(e)}`);
  }
});

// --- telegram ---
el("#tg-secret-show").addEventListener("click", () => {
  const input = el<HTMLInputElement>("#tg-secret");
  input.type = input.type === "password" ? "text" : "password";
});
el("#tg-secret-gen").addEventListener("click", async () => {
  if (!confirm("Сгенерировать новый секрет? Старая ссылка перестанет работать.")) return;
  try {
    el<HTMLInputElement>("#tg-secret").value = await api.tgGenerateSecret();
    dirtyTg = true;
    setStatus("секрет сгенерирован — сохраните настройки");
  } catch (e) {
    setStatus(String(e));
  }
});
el("#tg-save").addEventListener("click", async () => {
  const splitLines = (v: string) =>
    v.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  try {
    await api.tgUpdateConfig({
      host: el<HTMLInputElement>("#tg-host").value.trim(),
      port: Number(el<HTMLInputElement>("#tg-port").value),
      secret: el<HTMLInputElement>("#tg-secret").value.trim(),
      poolSize: Number(el<HTMLInputElement>("#tg-pool").value),
      fallbackCfproxy: el<HTMLInputElement>("#tg-cf").checked,
      cfproxyH2Media: el<HTMLInputElement>("#tg-h2").checked,
      disableSecure: el<HTMLInputElement>("#tg-insecure").checked,
      fakeTlsDomain: el<HTMLInputElement>("#tg-faketls").value.trim(),
      forceTestDc: el<HTMLInputElement>("#tg-testdc").checked,
      proxyProtocol: el<HTMLInputElement>("#tg-pp").checked,
      cfproxyUserDomains: splitLines(el<HTMLTextAreaElement>("#tg-cf-domains").value),
      cfproxyWorkerDomains: splitLines(el<HTMLTextAreaElement>("#tg-cf-workers").value),
      dcRedirects: splitLines(el<HTMLTextAreaElement>("#tg-dc-redirects").value),
    });
    dirtyTg = false;
    setStatus("настройки TG сохранены");
  } catch (e) {
    setStatus(String(e));
  }
  await refresh();
});

// --- настройки ---
el("#settings-save").addEventListener("click", async () => {
  try {
    await api.updateAppSettings({
      tgEnabledOnStart: el<HTMLInputElement>("#set-tg-start").checked,
      zapretEnabledOnStart: el<HTMLInputElement>("#set-zapret-start").checked,
      stopZapretOnExit: el<HTMLInputElement>("#set-stop-zapret").checked,
      checkUpdatesOnStart: el<HTMLInputElement>("#set-check-updates").checked,
      zapretUpdateSource: el<HTMLSelectElement>("#set-update-source").value,
    });
    dirtySettings = false;
    setStatus("настройки сохранены");
  } catch (e) {
    setStatus(String(e));
  }
  await refresh();
});

// --- логи ---
async function refreshLogs() {
  try {
    const logs = await api.getLogs();
    const pre = el("#logs");
    pre.textContent = logs.join("\n");
    pre.scrollTop = pre.scrollHeight;
  } catch (e) {
    setStatus(`Логи: ошибка: ${String(e)}`);
  }
}
el("#logs-refresh").addEventListener("click", () => void refreshLogs());
el("#logs-export").addEventListener("click", async () => {
  try {
    const path = await api.exportLogs();
    setStatus(`журнал сохранён: ${path}`);
  } catch (e) {
    setStatus(String(e));
  }
});

async function checkAppUpdate(manual: boolean) {
  try {
    const upd = await check();
    if (!upd) {
      if (manual) setStatus("Приложение актуально");
      return;
    }
    const ok = confirm(`Доступно обновление ${upd.version}\n\n${upd.body ?? ""}\n\nУстановить сейчас?`);
    if (!ok) {
      setStatus(`Доступно обновление ${upd.version}`);
      return;
    }
    setStatus(`Скачивание ${upd.version}…`);
    await upd.downloadAndInstall((e) => {
      if (e.event === "Started") setStatus(`Скачивание ${upd.version}…`);
      else if (e.event === "Progress") setStatus(`Установка ${upd.version}…`);
      else if (e.event === "Finished") setStatus(`Установка завершена, перезапуск…`);
    });
    setStatus("Перезапуск приложения…");
    await api.restartApp();
  } catch (e) {
    setStatus(`Обновление: ${String(e)}`);
  }
}

el("#app-update-check").addEventListener("click", () => void checkAppUpdate(true));

void refresh();
void refreshComponent();
