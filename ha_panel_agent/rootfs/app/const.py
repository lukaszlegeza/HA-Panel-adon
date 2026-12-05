"""Constants for the HA Panel Agent Home Assistant Add-on."""

ADDON_NAME = "ha_panel_agent"
ADDON_VERSION = "0.3.9"
AGENT_VERSION_HEADER = f"addon-{ADDON_VERSION}"

DEFAULT_OPTIONS_PATH = "/data/options.json"
DEFAULT_CREDENTIALS_PATH = "/data/credentials.json"
DEFAULT_HA_CONFIG_DIR = "/homeassistant"
AI_MODELS_STATE_FILENAME = "ai_models.json"
CUSTOM_SENTENCES_REL_PARTS = ("custom_sentences", "pl", "ha_panel.yaml")

DEFAULT_HA_CORE_API_URL = "http://supervisor/core/api"
DEFAULT_HA_CORE_WS_URL = "ws://supervisor/core/websocket"
DEFAULT_SUPERVISOR_URL = "http://supervisor"

DEFAULT_WS_PATH = "/ws/agent"
HEARTBEAT_INTERVAL_SECONDS = 30
INITIAL_BACKOFF_SECONDS = 2
MAX_BACKOFF_SECONDS = 60

# Defense in Depth: Option keys (matching ha_panel_agent/config.yaml)
OPT_SERVER_URL = "server_url"
OPT_PAIRING_CODE = "pairing_code"
OPT_VERIFY_SSL = "verify_ssl"
OPT_READ_ONLY_MODE = "read_only_mode"
OPT_ALLOW_SERVICE_CALLS = "allow_service_calls"
OPT_ALLOW_REMOTE_UPDATES = "allow_remote_updates"
OPT_ALLOW_CLOUD_BACKUPS = "allow_cloud_backups"
OPT_ALLOW_CUSTOM_SENTENCES = "allow_custom_sentences"
OPT_ALLOW_VIEW_LOGS = "allow_view_logs"
OPT_COLLECT_HOST_METRICS = "collect_host_metrics"
OPT_BACKUP_ENCRYPTION_KEY = "backup_encryption_key"
OPT_LOG_LEVEL = "log_level"

# Anti-replay protection limits
ANTI_REPLAY_WINDOW_SECONDS = 30
REQUEST_ID_CACHE_TTL_SECONDS = 60

ERR_PERMISSION_DENIED_LOCAL = "permission_denied_by_local_policy"
