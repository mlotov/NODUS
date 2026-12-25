import "./styles.css";
import { api, type Dashboard } from "./api";
import { check } from "@tauri-apps/plugin-updater";

// Стартовый UI NODUS: каркас окна по брифу (раздел 7). Агент доводит разделы
// Zapret/Telegram/Logs/Settings до полного брифа; эта разметка — опорная точка,
// а не финальный дизайн.

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("#app not found");

app.innerHTML = `
  <header class="topbar">
    <div class="brand">◆ NODUS</div>
    <nav class="tabs" id="tabs">
      <button data-tab="dashboard" class="active">Обзор</button>
      <button data-tab="zapret">Zapret</button>
      <button data-tab="telegram">Telegram Proxy</button>
      <button data-tab="logs">Журналы</button>
      <button data-tab="settings">Настройки</button>
    </nav>
  </header>

  <main>
    <section data-view="dashboard">
      <div class="cards">
        <div class="card">
          <h2>Zapret <span class="hint">(YouTube / Discord)</span></h2>
          <p><span id="zapret-dot" class="dot"></span> <span id="zapret-state">…</span></p>
          <p class="muted" id="zapret-detail"></p>
          <p class="muted small" id="platform"></p>
          <button id="zapret-refresh">Обновить статус</button>
        </div>
        <div class="card">
          <h2>Telegram Proxy</h2>
          <p><span id="tg-dot" class="dot"></span> <span id="tg-state">…</span></p>
          <p class="muted" id="tg-endpoint"></p>
          <p class="muted" id="tg-stats"></p>
          <label class="row">
            <input type="checkbox" id="tg-enabled" /> включён
          </label>
          <div class="row">
            <button id="tg-copy">Скопировать ссылку</button>
            <button id="tg-open">Открыть в Telegram</button>
          </div>
        </div>
      </div>
      <p class="muted small">
        Подсказка: для zapret в браузере должен быть включён безопасный DNS (Secure DNS) —
        как в README апстрима Flowseal/zapret-discord-youtube.
      </p>
    </section>

    <section data-view="zapret" hidden>
      <h2>Zapret</h2>
      <p class="muted" id="zapret-platform-note"></p>
      <p class="muted">
        Стартер: стратегия и установка службы — этап 6 разработки (см. бриф).
        Здесь появятся: выбор стратегии, Game Filter, YouTube WS, IPSet Filter,
        кнопки «Применить и перезапустить службу» / «Удалить службу» / «Диагностика».
      </p>
      <label class="row">
        Стратегия
        <select id="strategy-select">
          <option value="general">general</option>
        </select>
      </label>
      <button id="zapret-apply">Применить стратегию</button>
      <button id="diag-run">Диагностика</button>
      <ul id="diag-list" class="diag"></ul>
    </section>

    <section data-view="telegram" hidden>
      <h2>Telegram Proxy</h2>
      <p class="muted">
        Полная форма настроек (порт, секрет, DC-редиректы, расширенные CF/Fake TLS) —
        этап 4 брифа. Сейчас доступны тумблер и ссылка на вкладке «Обзор».
      </p>
    </section>

    <section data-view="logs" hidden>
      <h2>Журналы</h2>
      <pre id="logs" class="logs"></pre>
      <button id="logs-refresh">Обновить</button>
    </section>

    <section data-view="settings" hidden>
      <h2>Настройки</h2>
      <p class="muted">Автозапуск и прочее — этапы 4–8 брифа.</p>
    </section>
  </main>

  <footer id="statusbar" class="statusbar">готов</footer>
`;

const statusbar = document.querySelector<HTMLElement>("#statusbar")!;
function setStatus(text: string) {
  statusbar.textContent = text;
}

async function refresh() {
  try {
    const d: Dashboard = await api.getDashboard();
    const zapretDot = document.querySelector<HTMLElement>("#zapret-dot")!;
    const tgDot = document.querySelector<HTMLElement>("#tg-dot")!;
    zapretDot.className = "dot " + (d.zapret.service_state === "running" ? "on" : d.zapret.service_state === "error" ? "err" : "");
    document.querySelector("#zapret-state")!.textContent =
      d.zapret.service_state === "running"
        ? "служба запущена"
        : d.zapret.service_state;
    document.querySelector("#zapret-detail")!.textContent = d.zapret.detail;

    document.querySelector("#platform")!.textContent =
      `платформа: ${d.platform}` +
      (d.platform === "macos"
        ? " · Game Filter и YouTube WS недоступны (вырезаны в macOS-апстриме), стратегии — macOS-набор"
        : "");
    const note = document.querySelector("#zapret-platform-note");
    if (note) {
      note.textContent =
        d.platform === "macos"
          ? "macOS: движок utunws + LaunchDaemon, набор стратегий из strategies.tsv (21 шт.), режимы IPSet none/loaded/any."
          : "Windows: служба NodusZapret + winws2/WinDivert, стратегии из strategies.json (24 шт.).";
    }

    tgDot.className = "dot " + (d.tg.running ? "on" : "");
    document.querySelector("#tg-state")!.textContent = d.tg.running ? "работает" : "выключен";
    document.querySelector("#tg-endpoint")!.textContent = `${d.tg.host}:${d.tg.port}`;
    document.querySelector("#tg-stats")!.textContent = d.tg.stats_summary ?? "";
    (document.querySelector<HTMLInputElement>("#tg-enabled")!).checked = d.tg.running;
    setStatus("обновлено");
    void loadStrategies();
    if (d.config.check_updates_on_start) {
      void (async () => {
        try {
          const upd = await check();
          if (upd) setStatus(`доступно обновление ${upd.version}`);
        } catch {
          /* ignore */
        }
      })();
    }
  } catch (e) {
    setStatus(`ошибка: ${String(e)}`);
  }
}

async function loadStrategies() {
  try {
    const list = await api.getStrategies();
    const sel = document.querySelector<HTMLSelectElement>("#strategy-select");
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = list.map((s) => `<option value="${s}">${s}</option>`).join("");
    if (list.includes(cur)) sel.value = cur;
  } catch {
    /* ignore */
  }
}

// --- переключение вкладок ---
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

// --- обработчики ---
document.querySelector("#zapret-refresh")?.addEventListener("click", () => void refresh());
document.querySelector("#tg-enabled")?.addEventListener("change", async (ev) => {
  const enabled = (ev.target as HTMLInputElement).checked;
  try {
    await api.tgSetEnabled(enabled);
    setStatus(enabled ? "TG: запрос запуска отправлен" : "TG: запрос остановки отправлен");
  } catch (e) {
    setStatus(`TG: ошибка: ${String(e)}`);
  }
  await refresh();
});
document.querySelector("#tg-copy")?.addEventListener("click", async () => {
  try {
    const link = await api.tgGetLink();
    await navigator.clipboard.writeText(link);
    setStatus("Ссылка Telegram скопирована");
  } catch (e) {
    setStatus(`Не удалось скопировать: ${String(e)}`);
  }
});
document.querySelector("#tg-open")?.addEventListener("click", async () => {
  // TODO(agent): открыть tg:// через opener-плагин с разрешением только на tg://
  setStatus("Открытие Telegram: этап интеграции opener");
});
document.querySelector("#zapret-apply")?.addEventListener("click", async () => {
  const select = document.querySelector<HTMLSelectElement>("#strategy-select")!;
  try {
    await api.zapretApply(select.value);
    setStatus("стратегия применена");
  } catch (e) {
    setStatus(String(e));
  }
});
document.querySelector("#diag-run")?.addEventListener("click", async () => {
  try {
    const items = await api.getDiagnostics();
    const ul = document.querySelector<HTMLElement>("#diag-list")!;
    ul.innerHTML = items.map((i) => `<li class="${i.ok ? "ok" : "bad"}">${i.name}: ${i.detail}</li>`).join("");
  } catch (e) {
    setStatus(String(e));
  }
});

async function refreshLogs() {
  try {
    const logs = await api.getLogs();
    document.querySelector("#logs")!.textContent = logs.join("\n");
  } catch (e) {
    setStatus(`Логи: ошибка: ${String(e)}`);
  }
}
document.querySelector("#logs-refresh")?.addEventListener("click", () => void refreshLogs());

void refresh();
