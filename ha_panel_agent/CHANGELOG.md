# Changelog

## 0.3.27

- Przejęcie pliku zdań zachowuje komentarze i układ: z pliku znikają tylko przeniesione wpisy.

## 0.3.26

- Akceptacja ostrzeżenia Marketplace z panelu (tylko po potwierdzeniu użytkownika).
- Błąd aktualizacji pokazuje komunikat z Home Assistant (wywołanie przez WebSocket zamiast REST).
- **Skan odwołań do encji:** obejmuje `.storage/person` (tylko numery linii). Dzienniki `.storage/trace.saved_traces` i `.storage/entity_manager_renames` nie zużywają limitu trafień.

## 0.3.25

- **Skan odwołań do encji (`find_entity_references`, tylko odczyt):** przed zmianą Entity ID panel pyta o pliki YAML, JSON, JS i `.storage` w konfiguracji HA, w których występuje dane ID (plik, linie, krótki fragment; w `.storage` tylko numery linii; pomijane `secrets.yaml`, `.storage/auth*`). Wymaga poziomu `access_integrations` co najmniej `read`. Dodatek niczego nie zmienia.

## 0.3.24

- **Kategorie automatyzacji:** panel może odczytywać i tworzyć kategorie automatyzacji Home Assistant (`config/category_registry/list`, `config/category_registry/create`, poziom `access_entities` jak dla etykiet), a dodatek subskrybuje zdarzenie `category_registry_updated` i zgłasza je jako zmianę rejestrów (`registries`).

## 0.3.23

- **Pliki grup `panel_<grupa>.yaml`:** nowy standard nazw plików zdań Assistant Lab (`custom_sentences/pl/panel_*.yaml`); stare `asystent_<grupa>.yaml` i `ha_panel.yaml` nadal działają, panel proponuje ich przeniesienie.
- **Własne intencje panelu (`intent_script`):** zarządzany pakiet `packages/ha_panel_intents.yaml` (komendy `read_intent_scripts`, `write_intent_scripts`). Ściśle walidowany: tylko `intent_script`, intencje `HAPanel<Nazwa>`, akcje z bezpiecznej listy usług (bez zamków, alarmów i syren), cele wyłącznie `entity_id` tej samej domeny, odpowiedź jako stały tekst, bez Jinja. Kopia przed zapisem, potem `intent_script.reload` i `conversation.reload`. Zdania `custom_sentences` mogą kierować do tych intencji.
- **`packages` w configuration.yaml:** `enable_packages` dopisuje tylko `packages: !include_dir_named packages` (ze znacznikiem `# HA Panel`, kopia pliku), `disable_packages` usuwa wyłącznie te linie. Gdy konfiguracja ma już własne `packages`, dodatek niczego nie zmienia. Po pierwszym włączeniu potrzebny jest restart HA.

## 0.3.22

- **Test rozpoznania zdań przez Home Assistant:** nowa komenda tylko do odczytu `conversation/agent/homeassistant/debug` (`sentences`: 1–50 zdań do 300 znaków, `language`), poziom `access_entities` odczyt. HA zwraca, co rozpozna (intencja, źródło: wbudowane / plik / wyzwalacz, encje), niczego nie wykonuje. Panel używa jej przed propozycją zdań Assistant Lab, w podglądzie i po `conversation.reload`.
- **Kopie zapasowe poza konfiguracją HA:** kopie `<plik>.panel.bak` (`remove_custom_sentences`) i `<plik>.bak` (`write_custom_sentences`) trafiają do katalogu danych dodatku `/data/custom_sentences_backups/` zamiast do `custom_sentences/pl/`; przy kolejnym zapisie stara kopia obok pliku jest usuwana. `restore_custom_sentences` szuka kopii najpierw w katalogu dodatku, potem obok pliku (kopie z 0.3.20).

## 0.3.21

- **Pliki grup szablonu Assistant Lab:** `read_custom_sentences` i `write_custom_sentences` przyjmują opcjonalny parametr `file`: `ha_panel.yaml` (domyślnie) albo `asystent_<grupa>.yaml` w `custom_sentences/pl/` (małe litery, cyfry, podkreślenia). Ta sama walidacja treści, kopia `<plik>.bak`, zapis atomowy i `conversation.reload`; inne nazwy i ścieżki są odrzucane.

## 0.3.20

- **Usuwanie zduplikowanych zdań z własnych plików `custom_sentences/pl/**/*.yaml`:** nowa komenda `remove_custom_sentences` (`file_path` jak z `list_custom_sentences`, maks. jeden podkatalog, `expected_sha256`, `remove`: 1–50 par `intent`/`sentence`) usuwa wyłącznie wskazane zdania (puste bloki `data` i intencje znikają), wymaga istnienia każdej pary (`not_found`), zapisuje kopię `<plik>.panel.bak`, zapisuje atomowo i przeładowuje `conversation.reload`. Plik `ha_panel.yaml` jest odrzucany (`managed_file`), tak jak `..`, ścieżki absolutne, `\` i dowiązania symboliczne.
- **Cofnięcie:** komenda `restore_custom_sentences` (`file_path`, `expected_sha256`) przywraca plik z `.panel.bak` (`no_backup`, gdy kopii brak), usuwa kopię i przeładowuje `conversation.reload`. Obie komendy wymagają `access_custom_sentences=read_action_edit` i akcji panelu `manage_automations`.

## 0.3.19

- **Zdarzenia Home Assistant w tunelu:** dodatek subskrybuje wybrane zdarzenia HA Core WebSocket (`entity_registry_updated`, `automation_reloaded`, `state_changed` dla `update.*`, `repairs_issue_registry_updated`, `area/label/device_registry_updated`) i wysyła do panelu zgrupowany komunikat `changed` (maks. raz na 10 s), a przy zmianach aktualizacji lub napraw także odświeżony `snapshot_push`.
- **Okresowy `snapshot_push`:** dodatek wysyła pełną migawkę aktualizacji i napraw co 15 minut jako zabezpieczenie obok zdarzeń.
- **Po połączeniu tunelu** dodatek wysyła `changed` ze wszystkimi obszarami, żeby panel dociągnął zmiany z czasu rozłączenia.

## 0.3.18

- **Etykiety:** panel może dodawać, edytować i usuwać etykiety Home Assistant (`config/label_registry/create|update|delete`), na tych samych zasadach co obszary (`access_entities` z edycją i akcja panelu `control_entities`).

## 0.3.17

- **Wersja dodatku w tunelu (audyt O19):** dodatek wysyła `X-Addon-Version` przy połączeniu i `addon_version` w heartbeat, więc panel od razu pobiera aktualną politykę dostępu.
- **Integracje (audyt O3):** `config_entries/update` (zmiana nazwy i opcji wpisu) wymaga teraz, tak jak `config_entries/disable`, akcji panelu `manage_integrations`.
- **Integracje z GitHuba (audyt O5):** w `.ha_panel_source.json` zapisywany jest SHA-256 pobranego archiwum (`archive_sha256`).
- **Panel boczny (audyt O7):** ostrzeżenie o nieprawidłowych wpisach w `integrations_allowed_repos`, które wcześniej były cicho pomijane.

## 0.3.16

- **Ochrona urządzeń bezpieczeństwa (`access_security_devices`, K2):** dodano osobną funkcję polityki `security_devices` (`off` / `read_action`, domyślnie `off`, nigdy nie dziedziczy z `access_level_global`). Wymagana wraz z akcją panelu `control_security_devices` dla `call_service` w domenach `lock`, `alarm_control_panel`, `valve`, dla `cover` z `device_class` `garage`/`gate`/`door` (lub przy braku pewności co do `device_class` / niejednoznacznym celu — zasada fail-closed po odczycie stanu encji przez `ha_bridge`) oraz dla wywołań `homeassistant.turn_on`/`turn_off`/`toggle` skierowanych na te urządzenia.
- **Stała blokada groźnych domen i usług w `call_service` (K2):** rozszerzono stałą blokadę o domeny `shell_command`, `python_script`, `pyscript` oraz usługę `homeassistant.stop` (zarówno w `LocalPolicyEvaluator`, jak i w `HomeAssistantBridge.call_service`).
- **Osobna zgoda na zmianę haseł kont HA (`allow_ha_password_change`, K2):** komenda WS `config/auth_provider/homeassistant/admin_change_password` wymaga teraz jednocześnie `access_ha_users=read_action_edit` oraz nowej opcji `allow_ha_password_change: true` (domyślnie `false`).
- **Przypięcie wersji i lista zaufanych repozytoriów dla integracji GitHub (W7):** `install_custom_integration` wymaga teraz parametru `ref` będącego tagiem wersji (np. `v1.2.3`, pobieranym wyłącznie z `/zip/refs/tags/<tag>`) lub pełnym 40-znakowym SHA commita (gałęzie typu `main`/`HEAD` są odrzucane), wymaga wpisu w nowej opcji `integrations_allowed_repos` (lista `właściciel/repozytorium`, pusta lista wyłącza instalację) oraz nowej akcji panelu `install_integrations` (stara akcja `install_updates` jest jeszcze akceptowana w 0.3.16 z ostrzeżeniem w logu dla zgodności wstecznej).
- **Korekta polityki komend WS (Ś3):** przeniesiono `backup/config/update` z `entities` do funkcji `backups` (poziom `read_action`, akcja panelu `create_backup`); `config_entries/disable` wymaga teraz osobnej akcji panelu `manage_integrations`.
- **Panel boczny Ingress i `get_access_policy`:** dodano obsługę nowych zabezpieczeń (`access_security_devices`, `allow_ha_password_change`, `integrations_allowed_repos`) w panelu bocznym Ingress oraz w odpowiedzi RPC `get_access_policy`; poprawiono także wyświetlanie wielopoziomowych opcji niedziedziczących (`access_integrations`) w panelu Ingress.

## 0.3.15

- **Makra Jinja `custom_templates/*_pl.jinja`:** dodano komendy RPC `list_custom_templates` (odczyt, bez rekurencji, maks. 20 plików / 64 KiB na plik, wzorzec nazwy `^[a-z0-9_]{1,40}_pl\.jinja$`, bez podążania za symlinkami, z flagą `writable` informującą o możliwości zapisu) oraz `write_custom_template` (walidacja parserem Jinja2 — na najwyższym poziomie wyłącznie `{% macro %}...{% endmacro %}`, komentarze i białe znaki, zakaz `secrets`, `__`, `config.`, kontrola `expected_sha256` / `force`, usuwanie `remove_file`, zapis atomowy, automatyczne tworzenie katalogu `custom_templates` oraz przeładowanie `homeassistant.reload_custom_templates`).
- Polityka lokalna dla `custom_templates`: odczyt wymaga poziomu `access_custom_sentences >= read`, a zapis poziomu `read_action_edit` oraz uprawnienia panelu `manage_automations`.
- **Testowanie zdań przez WS `assist_pipeline/run`:** dodano obsługę komendy `assist_pipeline/run` w białej liście akcji WebSocket (wyłącznie etap tekstowy `start_stage="intent"` i `end_stage="intent"`, bez etapów audio `stt`/`tts`, walidacja `input.text` 1–200 znaków bez znaków sterujących oraz opcjonalnych `pipeline` i `conversation_id`, zbieranie zdarzeń subskrypcji do `run-end`/`error` z limitem 20 s i maks. 50 zdarzeń w formacie `{"events": [{"type", "data", "timestamp"}]}`). Wymaga poziomu `access_entities >= read_action` oraz uprawnienia panelu `manage_automations`.

## 0.3.14

- **Instalacja integracji z GitHuba** (`access_integrations`, domyślnie wyłączone, nie dziedziczy poziomu globalnego): pobranie publicznego repozytorium github.com do `custom_components/<domena>` (bez ścieżek spoza katalogu, limity rozmiaru), lista własnych integracji. Po instalacji potrzebny restart HA.
- Dodawanie własnych repozytoriów dodatków (`store/repositories`, tylko link https) przy poziomie aktualizacji „odczyt i akcja”.

## 0.3.13

- **Dostęp awaryjny** (`access_emergency`, domyślnie wyłączony, suwak w panelu bocznym; nigdy nie dziedziczy poziomu globalnego): krótka stała lista akcji dla Super Admina panelu: logi Core/Supervisora/hosta, kontrola konfiguracji, restart Core, Supervisora i hosta, lista i usunięcie wpisu integracji. Bez powłoki i bez dowolnych ścieżek Supervisora.

## 0.3.12

- Podpinanie z panelu syntezy mowy (Piper) i rozpoznawania mowy (Whisper) przez integrację Wyoming. Dźwięk idzie z Home Assistant do dodatku, a dalej szyfrowanym WebSocketem do panelu; porty 10200 i 10300 nie są publikowane na hoście. Istniejące integracje Wyoming są tylko zgłaszane do panelu, dodatek ich nie zmienia.
- Asystent tworzony z panelu nazywa się „HA Panel Assistant” (model `ha-panel-assistant`).

## 0.3.11
- **Sekrety:** informacje o dodatkach wysyłane do panelu (`addons/*/info`) nie zawierają już pola `options` (hasła i klucze dodatków zostają w domu).
- **Panel boczny przez Ingress (`ingress: true`, `panel_admin: true`):** dodano wbudowany, jednoplikowy interfejs WWW do zarządzania poziomami dostępu `access_*` (legenda raz u góry, poziom globalny, tabela funkcji z przyciskami w jednej linii dla dozwolonych poziomów i podglądem poziomu wynikowego, „Zapisz i zrestartuj”, jasny i ciemny motyw, układ mobilny, bez zewnętrznych zasobów).
- **Bezpieczeństwo panelu bocznego:** serwer przyjmuje połączenia wyłącznie od proxy Ingress (`172.30.32.2`), zapis wymaga nagłówka anty-CSRF (`X-HA-Panel-Ingress: 1`), modyfikuje wyłącznie zwalidowane klucze `access_*` (zachowując pozostałe opcje bez zmian, nigdy nie zwracając ani nie logując sekretów/opcji), po zapisie przez `POST /addons/self/options` restartuje dodatek, a ewentualna awaria serwera WWW nie zatrzymuje tunelu WSS.
- **Krótkie opisy konfiguracji (`translations/pl.yaml`, `en.yaml`):** pełna legenda poziomów pozostaje wyłącznie przy `access_level_global`, a pozostałe opcje `access_*` mają po jednej zwięzłej linii opisu.
- **Przejęcie ręcznej integracji Ollama:** rozszerzono `ai_models_status` o pola `adopted` i `manual_candidate`, dodano RPC `ai_models_adopt` (`{entry_id}`, funkcja `ai_models`, poziom `read_action_edit`, bez żadnego zapisu w HA, z błędami `not_found`, `url_mismatch`, `already_managed` i porównywaniem znormalizowanych URL) oraz zabezpieczono `ai_models_apply` błędem `manual_integration_exists` przy istniejącym ręcznym wpisie o tym samym adresie.
- **Wzmocnienie `LocalPolicyEvaluator`:** zablokowano domeny `hassio` i `supervisor` oraz nieprawidłowe nazwy `domain`/`service` w `call_service`, aby zdalny panel nie mógł modyfikować opcji dodatku żadnym kanałem (`call_service`, `ha_rest`, `ws_command`, `supervisor_action`).

## 0.3.10
- **Poziomy dostępu zamiast przełączników binarnych:** zastąpiono `read_only_mode`, `allow_*` oraz `collect_host_metrics` czytelną konfiguracją poziomów dostępu: globalnym `access_level_global` (domyślnie `read`) oraz opcjami per funkcja (`access_entities`, `access_custom_sentences`, `access_updates`, `access_backups`, `access_ai_models`, `access_logs`, `access_metrics`, `access_ha_users`, domyślnie `global`). Jawna wartość przy funkcji zawsze wygrywa z poziomem globalnym, bez po cichu unieważnianych suwaków.
- **Automatyczna migracja opcji z wersji <= 0.3.9:** przy pierwszym starcie 0.3.10 dodatek mapuje stare przełączniki na nowe poziomy bez podnoszenia uprawnień ponad dawny skutek i zapisuje wynik przez Supervisor API (`/addons/self/options`); jeśli zapis nie jest możliwy, stosuje bezpieczne mapowanie w pamięci i loguje ostrzeżenie.
- **Jednolita, domyślnie zamknięta polityka (`LocalPolicyEvaluator`) i nowe RPC `get_access_policy`:** każda akcja RPC ma przypisaną funkcję i wymagany poziom (nieprzypisane akcje są domyślnie blokowane). Odmowa zwraca kod `permission_denied_by_local_policy`, komunikat po polsku z nazwą opcji i wymaganym poziomem oraz strukturę `error.details` (`feature`, `option`, `effective`, `required`).
- **Nowe RPC `list_custom_sentences` (tylko odczyt):** rekurencyjny odczyt surowych plików UTF-8 z `custom_sentences/pl/**/*.yaml` (stały język `pl`, bez parametru ścieżki, odmowa symlinków i wyjść poza katalog, tylko zwykłe pliki, limity 50 plików / 256 KB na plik / 1 MB łącznie, posortowane ścieżki, oznaczenie `managed_by_panel` wyłącznie dla `custom_sentences/pl/ha_panel.yaml`). Wymaga poziomu co najmniej `read` w `access_custom_sentences` (`off` blokuje również odczyt).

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

