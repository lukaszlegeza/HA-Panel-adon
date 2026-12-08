# HA Panel Agent — Dokumentacja dodatku

Dodatek **HA Panel Agent** łączy Twoją instancję Home Assistant OS / Supervised z platformą **HA Panel** przy użyciu zaszyfrowanego, wychodzącego tunelu WebSocket (**WSS**).

## Szybki start

1. W Portalu Klienta **HA Panel** dodaj nową instancję i wygeneruj jednorazowy **Kod parujący** (ważny 10 minut).
2. W zakładce **Konfiguracja** tego dodatku wypełnij:
   - **`server_url`** — pełny adres serwera HA Panel (np. `https://panel.twojadomena.pl`).
   - **`pairing_code`** — jednorazowy kod parujący z Portalu Klienta.
3. Kliknij **Zapisz** i uruchom dodatek (**Start**).
4. Po udanym sparowaniu sekret instancji zostanie bezpiecznie zapisany w `/data/credentials.json` (`chmod 0600`). Kod parujący możesz pozostawić lub wyczyścić — ponowne parowanie nastąpi dopiero po wpisaniu **nowego** kodu (np. po rotacji sekretu w panelu).

## Bezpieczeństwo (Defense in Depth)

- **Panel boczny w Home Assistant (Ingress, od 0.3.11):**
  - Dodatek udostępnia panel boczny **HA Panel Agent** wyłącznie dla administratorów HA (`panel_admin: true`) przez mechanizm Home Assistant Ingress (bez otwierania portów).
  - Panel pozwala w jednym widoku ustawić poziom globalny, poziomy poszczególnych funkcji `access_*` (z podglądem poziomu wynikowego), suwak `allow_ha_password_change` oraz listę `integrations_allowed_repos`, zapisać konfigurację przez Supervisor API (`POST /addons/self/options`) i zrestartować dodatek.
  - Serwer przyjmuje połączenia wyłącznie od proxy Ingress (`172.30.32.2`), wymaga nagłówka anty-CSRF (`X-HA-Panel-Ingress: 1`), zmienia wyłącznie lokalne opcje polityki dostępu i nigdy nie wyświetla ani nie loguje kodu parowania, klucza szyfrowania kopii ani innych sekretów. Ewentualna awaria serwera WWW nie zatrzymuje tunelu WSS.
  - Zdalny panel HA Panel nie może zmieniać opcji dodatku żadną komendą przez tunel (`call_service` stale blokuje domeny `hassio`, `supervisor`, `shell_command`, `python_script`, `pyscript` oraz usługę `homeassistant.stop`, a `ha_rest`, `ws_command` i `supervisor_action` nie zezwalają na dostęp do opcji dodatku ani Ingress).
- **Poziomy dostępu (od 0.3.10):** zamiast suwaków binarnych dodatek używa jawnych poziomów dostępu dla każdej funkcji:
  - `off` (**Wyłączone**) — blokuje nawet odczyt (dostępne dla `access_custom_sentences`, `access_logs`, `access_metrics`).
  - `read` (**Tylko odczyt**) — panel widzi dane, ale nic nie zmienia (domyślny poziom globalny po instalacji).
  - `read_action` (**Odczyt i akcja**) — wywołania usług, uruchomienia, przeładowania, instalacje aktualizacji i wykonywanie kopii `.enc`.
  - `read_action_edit` (**Odczyt, akcja i edycja**) — zapis konfiguracji, plików, tworzenie i usuwanie zasobów.
  - `global` — funkcja dziedziczy poziom z `access_level_global` (przycięty w dół do swojego maksimum). Jawna wartość ustawiona przy konkretnej funkcji zawsze wygrywa z poziomem globalnym — nic nie jest po cichu unieważniane.
- **Dostępne opcje funkcji:**
  - `access_level_global` (domyślnie `read`) — globalny poziom dostępu (`read` / `read_action` / `read_action_edit`).
  - `access_entities` (`read` / `read_action` / `read_action_edit`) — stany, rejestry, usługi (z wyłączeniem urządzeń bezpieczeństwa oraz zablokowanych domen/usług), automatyzacje, obszary i etykiety, udostępnianie encji Asystentowi (`homeassistant/expose_entity`), uruchamianie testu zdania w potoku Asystenta (`assist_pipeline/run` — wymaga co najmniej `read_action` oraz uprawnienia panelu `manage_automations`, wyłącznie etap tekstowy `intent`, bez audio `stt`/`tts`), pulpity, konfiguracja integracji (`config_entries/update` i `config_entries/disable` wymagają akcji panelu `manage_integrations`, od 0.3.17), sterowanie dodatkami.
  - `access_security_devices` (`off` / `read_action`, domyślnie `off`, **nie dziedziczy z `global`**, od 0.3.16) — osobna lokalna zgoda na `call_service` dla domen `lock`, `alarm_control_panel`, `valve` oraz `cover`, gdy encja docelowa ma `device_class` `garage`, `gate` lub `door` (w razie braku pewności co do `device_class` lub przy niejednoznacznym celu encja traktowana jest jako wrażliwa). Wymaga również akcji panelu `control_security_devices`. **Ograniczenie:** zgoda obejmuje bezpośrednie sterowanie tymi urządzeniami. Skrypt, scena lub automatyzacja, które same otwierają zamek lub bramę, są traktowane jak zwykłe encje (`access_entities`), więc nie dawaj panelowi uprawnień do skryptów, które sterują urządzeniami bezpieczeństwa, jeśli tego nie chcesz.
  - `access_custom_sentences` (`off` / `read` / `read_action_edit`) — odczyt plików `custom_sentences/pl/**/*.yaml` (`list_custom_sentences`, `read_custom_sentences`), zapis stałego pliku `custom_sentences/pl/ha_panel.yaml` (`write_custom_sentences` + `conversation.reload`), usuwanie wskazanych zdań z własnych plików `custom_sentences/pl/**/*.yaml` z kopią `.panel.bak` i cofnięciem (`remove_custom_sentences`, `restore_custom_sentences`) oraz odczyt/zapis makr Jinja `custom_templates/*_pl.jinja` (`list_custom_templates`, `write_custom_template` + `homeassistant.reload_custom_templates`).
  - `access_updates` (`read` / `read_action`) — podgląd i instalacja aktualizacji HA oraz dodatków Supervisor.
  - `access_backups` (`read` / `read_action`) — podgląd i edycja konfiguracji kopii (`backup/config/update` na poziomie `read_action` z akcją panelu `create_backup`) oraz tworzenie i wysyłka zaszyfrowanych kopii `.enc`.
  - `access_ai_models` (`read` / `read_action_edit`) — status (`ai_models_status` z polami `adopted` i `manual_candidate`), przejęcie ręcznej integracji Ollama (`ai_models_adopt` bez zmian w HA, wyłącznie gdy znormalizowany adres wpisu odpowiada `<server_url>/ollama`) oraz podpinanie/odpinanie modelu językowego HA Panel (ochrona błędem `manual_integration_exists`, usuwanie tylko wpisów utworzonych lub przejętych przez dodatek; HA musi osiągać `server_url` i ufać jego certyfikatowi).
  - Ten sam poziom obejmuje głos (`ai_voice_status`, `ai_voice_apply`, `ai_voice_remove`): dodatek tworzy integrację Wyoming wskazującą na własne porty 10200 (Piper, TTS) i 10300 (Whisper, STT), nieopublikowane na hoście, i przekazuje dźwięk do panelu przez `WSS <server_url>/ws/voice/{tts|stt}` z sekretem instancji. Port przyjmuje połączenia tylko, gdy dany model jest podpięty.
  - `access_logs` (`off` / `read`) — podgląd końcówki dziennika błędów HA (`home-assistant.log`).
  - `access_metrics` (`off` / `read`) — odczyt metryk sprzętowych hosta z `/sys` i `/proc` bez podnoszenia uprawnień kontenera.
  - `access_ha_users` (`read` / `read_action_edit`) — lista użytkowników, osób i zdjęć profilowych oraz ich edycja/tworzenie/usuwanie. Zmiana hasła konta HA (`config/auth_provider/homeassistant/admin_change_password`) wymaga dodatkowo włączenia osobnej opcji **`allow_ha_password_change: true`** (domyślnie `false`, od 0.3.16).
  - `access_emergency` (`off` / `read_action`, domyślnie `off`, **nie dziedziczy z `global`**) — akcje awaryjne Super Admina (logi, kontrola konfiguracji, restart Core/Supervisor/hosta, lista i usunięcie wpisu integracji).
  - `access_integrations` (`off` / `read` / `read_action_edit`, domyślnie `off`, **nie dziedziczy z `global`**) — lista (`list_custom_integrations`) i instalacja (`install_custom_integration`) integracji z GitHuba. Od 0.3.16 instalacja wymaga:
    - podania przypiętej wersji w parametrze `ref` — wyłącznie tag wersji (np. `v1.2.3`, `2026.1.0`) lub pełny 40-znakowy skrót SHA commita (gałęzie typu `main`/`HEAD` są odrzucane),
    - wpisania repozytorium w opcji **`integrations_allowed_repos`** (lista wpisów `właściciel/repozytorium`; **pusta lista domyślnie całkowicie wyłącza instalację**),
    - akcji panelu `install_integrations` (w 0.3.16 akcja `install_updates` jest jeszcze akceptowana tymczasowo z ostrzeżeniem w logu dla zgodności wstecznej).
- **Automatyczna migracja z wersji <= 0.3.9:** przy pierwszym starcie 0.3.10 dawne przełączniki (`read_only_mode`, `allow_*`, `collect_host_metrics`) są automatycznie mapowane na nowe poziomy bez podnoszenia uprawnień i zapisywane przez Supervisor API (`/addons/self/options`). Jeśli zapis nie jest możliwy, dodatek stosuje bezpieczne mapowanie w pamięci i zapisuje ostrzeżenie w logach.
- **Domyślnie zamknięta polityka i podwójna bramka:** każda akcja RPC musi mieć przypisaną funkcję i wymagany poziom w `LocalPolicyEvaluator` (akcje nieprzypisane są domyślnie blokowane) oraz jednocześnie spełniać uprawnienia RBAC użytkownika po stronie panelu (`allowed_actions`). Panel może odczytać bieżące poziomy komendą `get_access_policy`.
- **Mapowanie katalogu konfiguracji (`homeassistant_config`, od 0.3.7):**
  - Aby czytać i zapisywać własne zdania Asystenta, dodatek deklaruje w `config.yaml` mapowanie `homeassistant_config` (`read_only: false`, montowane w kontenerze w `/homeassistant`).
  - **Jawna informacja o zakresie dostępu:** to mapowanie daje kontenerowi dodatku techniczny dostęp do całego katalogu konfiguracji Home Assistanta (w tym również do `secrets.yaml` i innych plików YAML).
  - Kod dodatku realizuje jednak wyłącznie pięć dedykowanych metod o ścisłym zakresie:
    - `list_custom_sentences` (od 0.3.10, tylko odczyt): rekurencyjnie odczytuje surowe pliki UTF-8 `custom_sentences/pl/**/*.yaml` z odmową symlinków i wyjść poza katalog oraz limitami (50 plików / 256 KB na plik / 1 MB łącznie), bez parsowania i bez jakiegokolwiek zapisu.
    - `read_custom_sentences` i `write_custom_sentences`: działają wyłącznie na **jednym stałym pliku** `/homeassistant/custom_sentences/pl/ha_panel.yaml` — z blokadą symlinków w każdym segmencie ścieżki, limitem rozmiaru 64 KiB, bezpiecznym parserem YAML, ścisłą walidacją schematu i białą listą wbudowanych intencji HA, kopią `.bak` przed zapisem oraz zapisem atomowym.
    - `list_custom_templates` i `write_custom_template` (od 0.3.15): działają wyłącznie na bezpośrednich plikach `custom_templates/*_pl.jinja` (bez rekurencji, wzorzec nazwy `^[a-z0-9_]{1,40}_pl\.jinja$`, maks. 20 plików / 64 KiB na plik) — z blokadą symlinków i wyjść poza katalog, walidacją składni Jinja2 (na najwyższym poziomie wyłącznie `{% macro %}...{% endmacro %}`, komentarze i białe znaki, zakaz `secrets`, `__`, `config.`), zapisem atomowym, kontrolą `expected_sha256` / `force` oraz przeładowaniem `homeassistant.reload_custom_templates`. Kod dodatku nigdy nie czyta ani nie modyfikuje `secrets.yaml` ani plików spoza `custom_sentences/pl/` i `custom_templates/`.
- **Szyfrowanie kopii zapasowych po stronie klienta (`backup_encryption_key`):**
  - Hasło o długości min. 8 znaków pozostaje wyłącznie w Twoim Home Assistancie.
  - Kopie zapasowe są szyfrowane lokalnie algorytmem **AES-256-GCM** przed wysłaniem do HA Panel.
- **Podpisy HMAC-SHA256 i Anti-Replay:**
  - Każda zdalna komenda RPC jest podpisywana efemerycznym kluczem sesji i odrzucana, jeśli znacznik czasu odbiega o więcej niż `±30s` lub `request_id` został już użyty.
  - Każda zablokowana akcja jest rejestrowana w lokalnym Dzienniku (Logbook) Home Assistanta.
