# Changelog

## 0.3.9
- Poprawka: „Podepnij” odrzucało prawdziwy klucz instancji (`hpo_<prefiks>.<sekret>`, zawiera kropkę).

## 0.3.8
- Podpinanie modelu językowego z panelu: komendy `ai_models_apply`, `ai_models_remove`, `ai_models_status` tworzą i usuwają integrację Ollama z agentem rozmowy „HA Panel”.
- Adres proxy dodatek składa z własnego `server_url`; usuwa wyłącznie wpisy, które sam utworzył.
- Zmiany wymagają `read_only_mode: false`, `allow_service_calls: true` i uprawnienia `control_entities`.

## 0.3.7
- Dodano mapowanie `map: homeassistant_config (read_only: false)` (montowane w `/homeassistant`) oraz nową opcję konfiguracji `allow_custom_sentences` (domyślnie `false`).
- Dodano dwie dedykowane komendy RPC bez parametru ścieżki (`read_custom_sentences`, `write_custom_sentences`) operujące wyłącznie na stałym pliku `/homeassistant/custom_sentences/pl/ha_panel.yaml`: odmowa dowiązań symbolicznych (symlink) na każdym segmencie ścieżki, limit rozmiaru 64 KiB, bezpieczny parser YAML z odrzucaniem duplikatów kluczy i ścisłą walidacją schematu (tylko dozwolone klucze, biała lista wbudowanych intencji HA bez nieznanych intencji wymagających `intent_script`, wymóg `allow_sensitive: true` dla zamków/alarmów/drzwi/bram/otwierania osłon), kopia `.bak` przed zapisem, zapis atomowy (`fsync` + `os.replace`) oraz przeładowanie `conversation.reload`.
- Zapis wymaga `read_only_mode: false`, `allow_custom_sentences: true` oraz uprawnienia `manage_automations`; dodatek nigdy nie czyta ani nie modyfikuje `secrets.yaml` ani plików użytkownika.

## 0.3.6
- Rozszerzono białą listę komend WebSocket tylko do odczytu o obsługę podglądu udostępnionych encji Asystenta, aliasów z rejestru encji oraz diagnostyki przebiegów Assist Pipeline: `homeassistant/expose_entity/list`, `config/entity_registry/get`, `assist_pipeline/pipeline_debug/list`, `assist_pipeline/pipeline_debug/get` (z rygorystyczną walidacją parametrów).
- Dodano komendę zapisu `homeassistant/expose_entity` do białej listy zapisu (wymaga `read_only_mode: false`, `allow_service_calls: true` oraz uprawnienia `control_entities`) ze ścisłą walidacją listy asystentów (`conversation`, `cloud.alexa`, `cloud.google_assistant`), formatu `entity_ids` (limit 100) oraz logicznego typu `should_expose`.

## 0.3.5
- Dodano moduł `host_metrics.py` oraz komendę RPC `get_host_metrics` (tylko do odczytu, bez rozszerzania uprawnień dodatku) zbierającą brakujące metryki hosta (temperatura CPU z `/sys/class/thermal` i `/sys/class/hwmon`, obciążenie, CPU/RAM/dysk, sieć, uptime) z jawnym komunikatem, gdy sprzęt nie udostępnia czujnika temperatury.
- Dodano opcję konfiguracji `collect_host_metrics` (domyślnie `true`).
- Rozszerzono białą listę polityki lokalnej o bezpieczną obsługę kreatora instalacji integracji (`config/config_entries/flow*`, wyłącznie dla domeny `systemmonitor`), komend `person/list`, `person/create`, `person/update` oraz obsługę zdjęć profilowych użytkowników HA (`fetch_ha_image`, `upload_ha_image`).
- Zaostrzono walidację bezpieczeństwa w polityce lokalnej i warstwie HTTP (`fetch_ha_image`, `upload_ha_image`, `ha_rest`): ścisłe wzorce ścieżek bez traversal (`..`, `.`, `\`, `%`, `//`, `?`, `#`, znaków sterujących i pełnych URL), blokada przekierowań (`allow_redirects=False`), weryfikacja typu MIME, sygnatury obrazu i strumieniowego limitu rozmiaru 2 MB oraz ograniczenie `config/config_entries/flow` wyłącznie do aktywnych kroków domeny `systemmonitor` (z blokadą zapisu w `read_only_mode`).

## 0.3.4
- Naprawiono ładowanie listy aplikacji/dodatków Supervisor: dłuższe limity czasu dla `/store` (35s), jawne raportowanie przyczyny błędu (`missing_supervisor_token`, `forbidden`, `timeout`, `http_*`), rozszerzony regex slugów o kropki i wielkie litery oraz odczyt `supervisor/info`, `core/info`, `os/info`, `host/info` (w tym detekcja wymaganego restartu HAOS).
- Dodano obsługę konfiguracji integracji: ścieżki REST `config/config_entries/options/flow*` oraz `config/config_entries/entry/*`, a także komendy WebSocket `config_entries/update` i `config_entries/disable`.
- Dodano komendę WebSocket `lovelace/config/save` umożliwiającą automatyczną aktualizację `entity_id` na pulpitach Lovelace.

## 0.3.3
- Skrypt startowy ładuje zmienne kontenera (`with-contenv`), aby agent na pewno otrzymał `SUPERVISOR_TOKEN`.
- Nowy obraz bazowy `base-python:3.13-alpine3.22`; usunięto przestarzały `build.yaml`.
- Obsługiwane architektury: `aarch64` i `amd64` (32-bitowe usunięte).
- Agent zgłasza panelowi właściwy numer wersji.

## 0.3.2
- Dozwolone komendy WebSocket dla dashboardów Lovelace, śladów automatyzacji oraz tworzenia i usuwania pipeline'ów Asystenta.

## 0.3.1
- Rozszerzono białą listę komend WebSocket o obsługę pipeline'ów Asystenta głosowego (odczyt: `assist_pipeline/pipeline/list`, `stt/engine/list`, `tts/engine/list`, `conversation/agent/list`, `wake_word/info`; zapis: `assist_pipeline/pipeline/update`, `assist_pipeline/pipeline/set_preferred`).

## 0.3.0
- Dodano bezpieczne, filtrowane przez lokalną politykę komendy RPC zarządzania instancją (`ws_command`, `ha_rest`, `supervisor_action`) obsługujące:
  - edycję YAML automatyzacji/skryptów/scen (`/config/{domain}/config/{id}`),
  - CRUD obszarów (`config/area_registry/*`),
  - edycję encji oraz sprawdzanie powiązań (`config/entity_registry/update`, `search/related`),
  - zarządzanie dodatkami Supervisor (`/store`, `/addons/<slug>/start|stop|restart|update|install|uninstall`),
  - zarządzanie użytkownikami HA (`config/auth/*`, `config/auth_provider/homeassistant/*`),
  - konfigurację kopii zapasowych (`backup/config/*`, `backup/agents/info`).

## 0.2.1
- Naprawiono zdalne aktualizacje (`update.install`) na Home Assistant OS: nieblokujące wyzwalanie długotrwałych aktualizacji Core/OS/Add-ons (bez fałszywego timeoutu po 15s) z natychmiastowym raportowaniem błędów walidacji/autoryzacji.
- Lokalna kopia zapasowa przed aktualizacją (`update.install` z `backup: true`) wymaga teraz wyłącznie `read_only_mode: false` oraz `allow_remote_updates: true` (flaga `allow_cloud_backups` dotyczy wyłącznie eksportu zaszyfrowanych kopii poza HA).
- Dodano pobieranie rejestrów stref (`zone/list`) oraz etykiet (`config/label_registry/list`) w `get_registries`.

## 0.2.0
- Pierwsze wydanie dodatku **HA Panel Agent** dla Home Assistant OS / Supervised.
- Wychodzący tunel WSS z automatycznym wznawianiem (exponential backoff) i heartbeatem.
- Jednorazowe parowanie kodem z trwałym zapisem sekretu w `/data/credentials.json` (`0600`).
- Pełna architektura **Defense in Depth**: podpisy HMAC-SHA256, Anti-Replay (`±30s` / `60s` TTL), lokalne przełączniki polityki (`read_only_mode: true` domyślnie), wpisy do HA Logbook oraz szyfrowanie kopii zapasowych AES-256-GCM po stronie klienta.
- Integracja z Home Assistant Core REST/WebSocket API oraz Supervisor API przez `SUPERVISOR_TOKEN`.
