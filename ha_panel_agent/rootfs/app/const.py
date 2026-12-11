"""Constants for the HA Panel Agent Home Assistant Add-on."""

ADDON_NAME = "ha_panel_agent"
ADDON_VERSION = "0.3.24"
AGENT_VERSION_HEADER = f"addon-{ADDON_VERSION}"

DEFAULT_OPTIONS_PATH = "/data/options.json"
DEFAULT_CREDENTIALS_PATH = "/data/credentials.json"
DEFAULT_HA_CONFIG_DIR = "/homeassistant"
AI_MODELS_STATE_FILENAME = "ai_models.json"
CUSTOM_SENTENCES_REL_PARTS = ("custom_sentences", "pl", "ha_panel.yaml")
CUSTOM_TEMPLATES_DIR_NAME = "custom_templates"

DEFAULT_HA_CORE_API_URL = "http://supervisor/core/api"
DEFAULT_HA_CORE_WS_URL = "ws://supervisor/core/websocket"
DEFAULT_SUPERVISOR_URL = "http://supervisor"

DEFAULT_WS_PATH = "/ws/agent"
DEFAULT_INGRESS_HOST = "0.0.0.0"
DEFAULT_INGRESS_PORT = 8099
INGRESS_PROXY_IP = "172.30.32.2"
INGRESS_CSRF_HEADER = "X-HA-Panel-Ingress"
INGRESS_CSRF_VALUE = "1"
HEARTBEAT_INTERVAL_SECONDS = 30
SNAPSHOT_PUSH_INTERVAL_SECONDS = 900
CHANGED_DEBOUNCE_SECONDS = 10
INITIAL_BACKOFF_SECONDS = 2
MAX_BACKOFF_SECONDS = 60

# Defense in Depth: Option keys (matching ha_panel_agent/config.yaml)
OPT_SERVER_URL = "server_url"
OPT_PAIRING_CODE = "pairing_code"
OPT_VERIFY_SSL = "verify_ssl"
OPT_BACKUP_ENCRYPTION_KEY = "backup_encryption_key"
OPT_LOG_LEVEL = "log_level"

# Access level options (v0.3.10+)
OPT_ACCESS_LEVEL_GLOBAL = "access_level_global"
OPT_ACCESS_ENTITIES = "access_entities"
OPT_ACCESS_CUSTOM_SENTENCES = "access_custom_sentences"
OPT_ACCESS_UPDATES = "access_updates"
OPT_ACCESS_BACKUPS = "access_backups"
OPT_ACCESS_AI_MODELS = "access_ai_models"
OPT_ACCESS_LOGS = "access_logs"
OPT_ACCESS_METRICS = "access_metrics"
OPT_ACCESS_HA_USERS = "access_ha_users"
OPT_ACCESS_EMERGENCY = "access_emergency"
OPT_ACCESS_INTEGRATIONS = "access_integrations"
OPT_ACCESS_SECURITY_DEVICES = "access_security_devices"

# Extra local security policy options (v0.3.16+)
OPT_ALLOW_HA_PASSWORD_CHANGE = "allow_ha_password_change"
OPT_INTEGRATIONS_ALLOWED_REPOS = "integrations_allowed_repos"

ACCESS_OPTION_KEYS = frozenset(
    {
        OPT_ACCESS_LEVEL_GLOBAL,
        OPT_ACCESS_ENTITIES,
        OPT_ACCESS_CUSTOM_SENTENCES,
        OPT_ACCESS_UPDATES,
        OPT_ACCESS_BACKUPS,
        OPT_ACCESS_AI_MODELS,
        OPT_ACCESS_LOGS,
        OPT_ACCESS_METRICS,
        OPT_ACCESS_HA_USERS,
        OPT_ACCESS_EMERGENCY,
        OPT_ACCESS_INTEGRATIONS,
        OPT_ACCESS_SECURITY_DEVICES,
    }
)

ACCESS_OFF = "off"
ACCESS_READ = "read"
ACCESS_READ_ACTION = "read_action"
ACCESS_READ_ACTION_EDIT = "read_action_edit"
ACCESS_GLOBAL = "global"

# Legacy boolean option keys (migrated automatically on 0.3.10 startup / read)
OPT_READ_ONLY_MODE = "read_only_mode"
OPT_ALLOW_SERVICE_CALLS = "allow_service_calls"
OPT_ALLOW_REMOTE_UPDATES = "allow_remote_updates"
OPT_ALLOW_CLOUD_BACKUPS = "allow_cloud_backups"
OPT_ALLOW_CUSTOM_SENTENCES = "allow_custom_sentences"
OPT_ALLOW_VIEW_LOGS = "allow_view_logs"
OPT_COLLECT_HOST_METRICS = "collect_host_metrics"

LEGACY_POLICY_OPTION_KEYS = frozenset(
    {
        OPT_READ_ONLY_MODE,
        OPT_ALLOW_SERVICE_CALLS,
        OPT_ALLOW_REMOTE_UPDATES,
        OPT_ALLOW_CLOUD_BACKUPS,
        OPT_ALLOW_CUSTOM_SENTENCES,
        OPT_ALLOW_VIEW_LOGS,
        OPT_COLLECT_HOST_METRICS,
    }
)

# Anti-replay protection limits
ANTI_REPLAY_WINDOW_SECONDS = 30
REQUEST_ID_CACHE_TTL_SECONDS = 60

ERR_PERMISSION_DENIED_LOCAL = "permission_denied_by_local_policy"
