# HA Panel — Home Assistant Add-on Repository

Oficjalne repozytorium dodatków (Add-ons) dla **Home Assistant OS / Supervised**, umożliwiające bezpieczne połączenie Twojej instancji Home Assistant z platformą **HA Panel SaaS** bez otwierania portów na routerze.

## Dostępne dodatki

### HA Panel Agent (`ha_panel_agent`)
Lekki agent uruchamiany jako dodatek Home Assistant OS, który zestawia wychodzący tunel **WSS** do serwera HA Panel i wdraża architekturę **Defense in Depth**:
- **Zero otwartych portów** — połączenie jest zawsze inicjowane z Home Assistant na zewnątrz (HTTPS/WSS).
- **Jednorazowe parowanie kodem** — po sparowaniu sekret instancji jest zapisywany lokalnie w `/data/credentials.json` (`0600`), a po stronie serwera przechowywany wyłącznie jako solony hash `scrypt`.
- **Podpis HMAC-SHA256 + Anti-Replay** — każda komenda RPC jest podpisywana efemerycznym kluczem sesji i weryfikowana w oknie czasowym `±30s` z ochroną przed powtórzeniami (`60s` TTL).
- **Lokalna kontrola uprawnień (Zero Trust)** — przełączniki w konfiguracji dodatku (`read_only_mode: true` domyślnie, `allow_service_calls`, `allow_remote_updates`, `allow_cloud_backups`, `allow_view_logs`) działają lokalnie po stronie HA przed wywołaniem jakiegokolwiek API.
- **Szyfrowanie kopii zapasowych po stronie klienta (AES-256-GCM)** — klucz `backup_encryption_key` nigdy nie opuszcza Twojego Home Assistanta.

## Instalacja w Home Assistant OS / Supervised

1. W Home Assistant otwórz: **Ustawienia → Dodatki → Sklep z dodatkami**.
2. Kliknij menu **`⋮`** w prawym górnym rogu i wybierz **Repozytoria**.
3. Dodaj adres repozytorium:
   ```text
   https://github.com/lukaszlegeza/HA-Panel-adon
   ```
   *(Uwaga: jeśli repozytorium jest prywatne, upewnij się, że udostępnisz je publicznie przed instalacją z poziomu HA OS lub skonfigurujesz dostęp tokenem).*
4. Odśwież sklep z dodatkami, znajdź **HA Panel Agent** i kliknij **Zainstaluj**.
5. W zakładce **Konfiguracja** wpisz adres serwera (`server_url`) oraz jednorazowy kod parujący (`pairing_code`) wygenerowany w Portalu Klienta HA Panel.
6. Zapisz konfigurację i uruchom dodatek.
