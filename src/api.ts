import { invoke } from "@tauri-apps/api/core";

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

export interface StrategyInfo {
  id: string;
  file: string;
}

export interface ProxyConfigView {
  host: string;
  port: number;
  secret: string;
  pool_size: number;
  fallback_cfproxy: boolean;
  cfproxy_h2_media: boolean;
  disable_secure: boolean;
  fake_tls_domain: string;
  force_test_dc: boolean;
  proxy_protocol: boolean;
  cfproxy_user_domains: string[];
  cfproxy_worker_domains: string[];
  dc_redirects: string[];
}

export interface AppConfig {
  schema_version: number;
  platform: string | null;
  zapret_strategy: string | null;
  game_filter_mode: string;
  game_filter_tcp_range: string;
  game_filter_udp_range: string;
  youtube_ws_mode: string;
  ipset_filter_mode: string;
  tg: ProxyConfigView;
  tg_enabled_on_start: boolean;
  zapret_enabled_on_start: boolean;
  stop_zapret_on_exit: boolean;
  check_updates_on_start: boolean;
  zapret_update_source: string;
  autostart: boolean;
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
  app_version: string;
  zapret_assets_version: string | null;
}

export interface ZapretUpdateCheck {
  current_version: string | null;
  available_version: string | null;
  update_available: boolean;
  source: string;
  release_notes_url: string;
  reason: string | null;
  checked_at: string;
}

export interface ZapretPointer {
  version: string;
  dir: string;
  sha256: string;
  installed_at: string;
  source: string;
}

export interface ZapretComponentInfo {
  current: ZapretPointer | null;
  previous: ZapretPointer | null;
  root: string;
  current_dir: string;
  previous_dir: string;
}

export interface HostsCheck {
  up_to_date: boolean;
  detail: string;
  system_hosts_path: string;
}

export interface AppUpdateInfo {
  version: string;
  notes: string;
}

export const api = {
  getDashboard: () => invoke<Dashboard>("get_dashboard"),
  tgGetLink: () => invoke<string>("tg_get_link"),
  tgSetEnabled: (enabled: boolean) => invoke<boolean>("tg_set_enabled", { enabled }),
  tgGetStats: () => invoke<string | null>("tg_get_stats"),
  tgGenerateSecret: () => invoke<string>("tg_generate_secret"),
  tgUpdateConfig: (payload: Record<string, unknown>) =>
    invoke<void>("tg_update_config", payload),
  zapretStatus: () => invoke<ZapretStatus>("zapret_status"),
  zapretApply: (strategyId: string) => invoke<void>("zapret_apply", { strategyId }),
  zapretRemoveService: () => invoke<void>("zapret_remove_service"),
  zapretStartService: () => invoke<void>("zapret_start_service"),
  zapretStopService: () => invoke<void>("zapret_stop_service"),
  zapretSetOptions: (payload: Record<string, unknown>) =>
    invoke<void>("zapret_set_options", payload),
  getDiagnostics: () => invoke<DiagItem[]>("get_diagnostics"),
  getStrategies: () => invoke<StrategyInfo[]>("get_strategies"),
  setAutostart: (enabled: boolean) => invoke<void>("set_autostart", { enabled }),
  updateAppSettings: (payload: Record<string, unknown>) =>
    invoke<void>("update_app_settings", payload),
  zapretCheckUpdate: () => invoke<ZapretUpdateCheck>("zapret_check_update"),
  zapretApplyUpdate: (dryRun: boolean) =>
    invoke<string>("zapret_apply_update", { dryRun }),
  zapretRollback: () => invoke<string>("zapret_rollback"),
  zapretComponentInfo: () => invoke<ZapretComponentInfo>("zapret_component_info"),
  zapretUpdateIpset: () => invoke<number>("zapret_update_ipset"),
  zapretCheckHosts: () => invoke<HostsCheck>("zapret_check_hosts"),
  getLogs: () => invoke<string[]>("get_logs"),
  exportLogs: () => invoke<string>("export_logs"),
  openTgLink: () => invoke<void>("open_tg_link"),
  openZapretDir: () => invoke<string>("open_zapret_dir"),
  restartApp: () => invoke<void>("restart_app"),
  appUpdateCheck: () => invoke<AppUpdateInfo | null>("app_update_check"),
  appUpdateInstall: () => invoke<void>("app_update_install"),
};
