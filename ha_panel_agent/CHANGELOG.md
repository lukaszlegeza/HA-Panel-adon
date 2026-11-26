# Changelog

## 0.2.0
- Pierwsze wydanie dodatku **HA Panel Agent** dla Home Assistant OS / Supervised.
- Wychodzący tunel WSS z automatycznym wznawianiem (exponential backoff) i heartbeatem.
- Jednorazowe parowanie kodem z trwałym zapisem sekretu w `/data/credentials.json` (`0600`).
- Pełna architektura **Defense in Depth**: podpisy HMAC-SHA256, Anti-Replay (`±30s` / `60s` TTL), lokalne przełączniki polityki (`read_only_mode: true` domyślnie), wpisy do HA Logbook oraz szyfrowanie kopii zapasowych AES-256-GCM po stronie klienta.
- Integracja z Home Assistant Core REST/WebSocket API oraz Supervisor API przez `SUPERVISOR_TOKEN`.
