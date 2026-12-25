import { invoke } from "@tauri-apps/api/core";

// Типы согласованы с DTO в src-tauri/src/lib.rs — агент расширяет команды,
// не ломая эти сигнатуры без необходимости.

export interface TgStatus {
  running: boolean;
  host: string;
  port: number;
  link: string;
  stats_summary: string | null;
}

export interface ZapretStatus {
  service_state: "running" | "stopped" | "not_installed" | "error";
  strategy_id: string | null;
  detail: string;
}

export interface DiagItem {
  name: string;
  ok: boolean;
  detail: string;
}

export interface ProxyConfigView {
  host: string;
  port: number;
  secret: string;
  pool_size: number;
}

export interface AppConfig {
  schema_version: number;
  platform: string | null;
  tg: ProxyConfigView;
  tg_enabled_on_start: boolean;
  zapret_enabled_on_start: boolean;
  stop_zapret_on_exit: boolean;
  check_updates_on_start: boolean;
}

export interface PlatformFeatures {
  os: string;
  game_filter: boolean;
  youtube_ws: boolean;
  windows_service: boolean;
  launch_daemon: boolean;
}

export interface Dashboard {
  platform: string;
  features: PlatformFeatures;
  tg: TgStatus;
  zapret: ZapretStatus;
  config: AppConfig;
}

export const api = {
  getDashboard: () => invoke<Dashboard>("get_dashboard"),
  tgGetLink: () => invoke<string>("tg_get_link"),
  tgSetEnabled: (enabled: boolean) =>
    invoke<boolean>("tg_set_enabled", { enabled }),
  tgUpdateConfig: (host: string, port: number, secret: string) =>
    invoke<void>("tg_update_config", { host, port, secret }),
  zapretStatus: () => invoke<ZapretStatus>("zapret_status"),
  zapretApply: (strategyId: string) =>
    invoke<void>("zapret_apply", { strategyId }),
  getDiagnostics: () => invoke<DiagItem[]>("get_diagnostics"),
  getStrategies: () => invoke<string[]>("get_strategies"),
  setAutostart: (enabled: boolean) => invoke<void>("set_autostart", { enabled }),
  getLogs: () => invoke<string[]>("get_logs"),
};
