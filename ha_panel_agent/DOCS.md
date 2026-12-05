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

- **Domyślny tryb tylko do odczytu (`read_only_mode: true`):** po instalacji nikt z zewnątrz nie może wywoływać usług, zmieniać automatyzacji ani uruchamiać aktualizacji, dopóki sam lokalnie tego nie odblokujesz.
- **Lokalne przełączniki uprawnień:**
  - `allow_service_calls` — zezwala na wywoływanie usług HA i sterowanie encjami/automatyzacjami (w tym zmianę udostępnienia encji Asystentowi `homeassistant/expose_entity` przy wyłączonym `read_only_mode`).
  - `allow_remote_updates` — zezwala na instalowanie aktualizacji (`update.*`).
  - `allow_cloud_backups` — zezwala na wykonywanie i wysyłanie zaszyfrowanych kopii zapasowych `.enc`.
  - `allow_custom_sentences` — (domyślnie `false`) zezwala na zapis jednego stałego pliku `custom_sentences/pl/ha_panel.yaml` oraz przeładowanie `conversation.reload` przy wyłączonym `read_only_mode`.
  - `allow_view_logs` — zezwala na podgląd dziennika błędów HA.
- **Modele AI z panelu (od 0.3.8):** panel może utworzyć integrację Ollama z agentem rozmowy „HA Panel” (adres `<server_url>/ollama`, klucz per instancja). Wymaga `read_only_mode: false` i `allow_service_calls: true`. Home Assistant musi osiągać `server_url` i ufać jego certyfikatowi (`verify_ssl` dodatku nie dotyczy integracji Ollama). Dodatek usuwa tylko wpisy, które sam utworzył.
- **Mapowanie katalogu konfiguracji (`homeassistant_config`, od 0.3.7):**
  - Aby zapisywać plik `custom_sentences/pl/ha_panel.yaml`, dodatek deklaruje w `config.yaml` mapowanie `homeassistant_config` (`read_only: false`, montowane w kontenerze w `/homeassistant`).
  - **Jawna informacja o zakresie dostępu:** to mapowanie daje kontenerowi dodatku techniczny dostęp do całego katalogu konfiguracji Home Assistanta (w tym również do `secrets.yaml` i innych plików YAML).
  - Kod dodatku realizuje jednak wyłącznie dwie dedykowane metody (`read_custom_sentences`, `write_custom_sentences`) bez parametru ścieżki, działające na **jednym stałym pliku** `/homeassistant/custom_sentences/pl/ha_panel.yaml` — z blokadą symlinków w każdym segmencie ścieżki, limitem rozmiaru 64 KiB, bezpiecznym parserem YAML, ścisłą walidacją schematu i białą listą wbudowanych intencji HA, kopią `.bak` przed zapisem oraz zapisem atomowym. Kod dodatku nigdy nie czyta ani nie modyfikuje `secrets.yaml` ani żadnych plików użytkownika.
- **Tylko do odczytu dla Asystenta głosowego (od 0.3.6):**
  - Komendy odczytu `homeassistant/expose_entity/list`, `config/entity_registry/get`, `assist_pipeline/pipeline_debug/list` oraz `assist_pipeline/pipeline_debug/get` są dozwolone także w `read_only_mode: true` ze ścisłą walidacją parametrów.
- **Szyfrowanie kopii zapasowych po stronie klienta (`backup_encryption_key`):**
  - Hasło o długości min. 8 znaków pozostaje wyłącznie w Twoim Home Assistancie.
  - Kopie zapasowe są szyfrowane lokalnie algorytmem **AES-256-GCM** przed wysłaniem do HA Panel.
- **Podpisy HMAC-SHA256 i Anti-Replay:**
  - Każda zdalna komenda RPC jest podpisywana efemerycznym kluczem sesji i odrzucana, jeśli znacznik czasu odbiega o więcej niż `±30s` lub `request_id` został już użyty.
  - Każda zablokowana akcja jest rejestrowana w lokalnym Dzienniku (Logbook) Home Assistanta.
