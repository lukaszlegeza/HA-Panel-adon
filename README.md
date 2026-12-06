# HA Panel — Home Assistant Add-on Repository

Oficjalne repozytorium dodatków (Add-ons) dla **Home Assistant OS / Supervised**, umożliwiające bezpieczne połączenie Twojej instancji Home Assistant z platformą **HA Panel SaaS** bez otwierania portów na routerze.

## Dostępne dodatki

### HA Panel Agent (`ha_panel_agent`)
Lekki agent uruchamiany jako dodatek Home Assistant OS, który zestawia wychodzący tunel **WSS** do serwera HA Panel i wdraża architekturę **Defense in Depth**:
- **Zero otwartych portów** — połączenie jest zawsze inicjowane z Home Assistant na zewnątrz (HTTPS/WSS).
- **Jednorazowe parowanie kodem** — po sparowaniu sekret instancji jest zapisywany lokalnie w `/data/credentials.json` (`0600`), a po stronie serwera przechowywany wyłącznie jako solony hash `scrypt`.
- **Podpis HMAC-SHA256 + Anti-Replay** — każda komenda RPC jest podpisywana efemerycznym kluczem sesji i weryfikowana w oknie czasowym `±30s` z ochroną przed powtórzeniami (`60s` TTL).
- **Panel boczny Ingress (dla administratorów HA)** — czytelna tabela poziomów dostępu `access_*` z podglądem poziomu wynikowego i bezpiecznym zapisem wyłącznie kluczy `access_*` (bez wyświetlania sekretów, tylko od proxy `172.30.32.2`, z ochroną anty-CSRF).
- **Lokalna kontrola uprawnień (Zero Trust, poziomy dostępu)** — globalny poziom `access_level_global` (domyślnie `read` — Tylko odczyt) oraz osobne poziomy per funkcja (`access_entities`, `access_custom_sentences`, `access_updates`, `access_backups`, `access_ai_models`, `access_logs`, `access_metrics`, `access_ha_users`: `off` / `read` / `read_action` / `read_action_edit` lub `global`) działają lokalnie po stronie HA przed wywołaniem jakiegokolwiek API (polityka domyślnie zamknięta).
- **Bezpieczna obsługa `custom_sentences/pl` i `custom_templates/*_pl.jinja`** — `list_custom_sentences` czyta w trybie tylko do odczytu pliki `custom_sentences/pl/**/*.yaml` (bez symlinków, z limitami), zapis zdań dotyczy wyłącznie stałego pliku `custom_sentences/pl/ha_panel.yaml`, a `list_custom_templates` / `write_custom_template` zarządzają wyłącznie zwalidowanymi makrami Jinja `custom_templates/*_pl.jinja` (bez symlinków, zapis atomowy, przeładowanie `homeassistant.reload_custom_templates`).
- **Szyfrowanie kopii zapasowych po stronie klienta (AES-256-GCM)** — klucz `backup_encryption_key` nigdy nie opuszcza Twojego Home Assistanta.

## Instalacja w Home Assistant OS / Supervised

1. W Home Assistant otwórz: **Ustawienia → Aplikacje → Sklep z aplikacjami** (w starszych wersjach: Dodatki).
2. Kliknij menu **`⋮`** w prawym górnym rogu i wybierz **Repozytoria**.
3. Dodaj adres repozytorium:
   ```text
   https://github.com/lukaszlegeza/HA-Panel-adon
   ```
4. Odśwież sklep z dodatkami, znajdź **HA Panel Agent** i kliknij **Zainstaluj**.
5. W zakładce **Konfiguracja** wpisz adres serwera (`server_url`) oraz jednorazowy kod parujący (`pairing_code`) wygenerowany w Portalu Klienta HA Panel.
6. Zapisz konfigurację i uruchom dodatek.
