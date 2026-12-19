# RelayLab — TURN Echo & Churn CLI

Инструмент на Python 3.12 (stdlib, лицензия MIT) для проверки TURN relay: два независимых клиента A и B в одном процессе, long-term auth, CreatePermission, Send/Data echo с байт-в-байт проверкой, Refresh и cleanup.

## Одна команда для локального запуска (smoke / churn)
```bash
export TURN_USER=labuser TURN_PASS=labpass123
docker compose up -d coturn && docker compose run --rm cli --profile p2 --out-dir reports/p2 && docker compose down
