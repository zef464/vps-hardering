# vps-hardening

Базовое закрытие свежего Debian/Ubuntu VPS за один запуск. Идемпотентно, можно прогонять повторно.

## Что делает

| Было (свежий VPS) | Стало |
|---|---|
| root входит по паролю на 22 порту | root запрещён, вход только по ключу, пользователь `deploy`, нестандартный порт |
| все порты открыты | `ufw`: deny incoming, открыты только SSH (с rate limit), 80/443 и, по желанию, WireGuard |
| брутфорс SSH ничем не ограничен | `fail2ban` с нарастающим баном |
| обновления вручную | `unattended-upgrades` для security-патчей |
| дефолтные sysctl | anti-spoofing, без ICMP redirects, SYN cookies, закрытые kernel pointers |

## Запуск

```bash
scp -P 22 harden.sh audit.sh root@SERVER:/root/
ssh root@SERVER 'ADMIN_USER=deploy SSH_PORT=2222 \
  PUBKEY="$(cat ~/.ssh/id_ed25519.pub)" WG_PORT=51820 /root/harden.sh'
# НЕ закрывай текущую сессию, проверь вход в новом терминале:
ssh -p 2222 deploy@SERVER
sudo /root/audit.sh
```

Переменные: `ADMIN_USER`, `SSH_PORT`, `PUBKEY` (обязательно, без него скрипт не запустится, чтобы не запереть тебя), `ALLOW_PORTS` (по умолчанию `80/tcp 443/tcp`), `WG_PORT`.

## Защита от самоблокировки

- без `PUBKEY` скрипт останавливается;
- `sshd -t` проверяет конфиг до рестарта;
- SSH-порт открывается в ufw до включения firewall.

## Принципы

Никаких `0.0.0.0/0` просто потому, что так быстрее. Админские сервисы (БД, панели, метрики) слушают только localhost или WireGuard-интерфейс, наружу торчат только 80/443.

## Дальше

- `wireguard-admin-network` — отдельный админ-контур.
- `docker-prod-stack` — app/edge, Caddy, Postgres без публичного порта.
