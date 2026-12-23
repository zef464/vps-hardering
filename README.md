# vps-hardening

[![ci](https://github.com/zef464/vps-hardering/actions/workflows/ci.yml/badge.svg)](https://github.com/zef464/vps-hardering/actions/workflows/ci.yml)

Базовое закрытие свежего Debian/Ubuntu VPS одним скриптом: вход только по ключу, firewall «всё закрыто по умолчанию», защита от брутфорса, автообновления безопасности, криптография SSH по профилю [ssh-audit](https://www.ssh-audit.com/hardening_guides.html).

Главное отличие от «скрипта из гайда»: **скрипт нельзя запустить так, чтобы потерять доступ к серверу.** Он проверяет конфиг до рестарта, делает бэкапы и сам откатывает SSH и firewall через 10 минут, если ты не подтвердил, что новый вход работает.

## Что меняется

| Было (свежий VPS) | Стало |
|---|---|
| root входит по паролю на 22 порту | root запрещён, вход только по ключу под `deploy`, нестандартный порт, `AllowUsers` |
| SSH открыт всему интернету | `ufw limit` на SSH; с `SSH_ALLOW_FROM` только VPN-подсеть или доверенные IP |
| все порты открыты | `ufw`: deny incoming, открыты только SSH, 80/443 и, по желанию, WireGuard |
| брутфорс ничем не ограничен | `fail2ban` с нарастающим баном или `CrowdSec` с общими блоклистами |
| дефолтная криптография SSH | только современные KEX, шифры и MAC, RSA-ключи от 3072 бит, слабые DH-moduli удалены |
| обновления вручную | `unattended-upgrades` для security-патчей |
| дефолтные sysctl | anti-spoofing, без ICMP redirects и source routing, SYN cookies, закрытые kernel pointers |

Поддерживается: Debian и Ubuntu (`sudo`, `ufw`, `unattended-upgrades`), а также Fedora, RHEL, CentOS, Rocky и AlmaLinux (`wheel`, `firewalld`, `dnf-automatic`). Семья читается из `/etc/os-release` до любых изменений. CI: полный прогон на Ubuntu; на Debian 12/13 и RHEL-семействе — smoke с `--dry-run` в контейнерах. CrowdSec ставится только на Debian/Ubuntu.

## Быстрый старт

```bash
# 1. скопировать на сервер (ключ берётся с ТВОЕЙ машины)
scp harden.sh audit.sh harden.conf.example root@SERVER:/root/
scp ~/.ssh/id_ed25519.pub root@SERVER:/root/admin.pub

# 2. на сервере: сначала посмотреть, что изменится
ssh root@SERVER
cd /root && cp harden.conf.example harden.conf && nano harden.conf
./harden.sh --config harden.conf --dry-run

# 3. применить. Текущую сессию НЕ закрывать
./harden.sh --config harden.conf

# 4. в НОВОМ терминале проверить вход и подтвердить
ssh -p 2222 deploy@SERVER
sudo vps-hardening --confirm      # отменяет автооткат
sudo /root/audit.sh --ssh-audit --lynis
```

Без конфига тоже можно: `PUBKEY="$(cat /root/admin.pub)" ./harden.sh`.

## Настройки

Все параметры в [`harden.conf.example`](harden.conf.example), их же можно передать через переменные окружения (они важнее файла). Файл конфига **парсится, а не выполняется**: `$(...)` внутри него не сработает.

| Переменная | По умолчанию | Зачем |
|---|---|---|
| `PUBKEY` / `PUBKEY_FILE` | обязательно | без ключа скрипт не запустится |
| `ADMIN_USER` | `deploy` | админ с sudo |
| `SSH_PORT` | `2222` | меньше шума от ботов в логах |
| `SSH_ALLOW_FROM` | пусто (все) | CIDR через пробел, например `10.8.0.0/24 203.0.113.10` |
| `ALLOW_PORTS` | `80/tcp 443/tcp` | публичные порты |
| `WG_PORT` | пусто | открыть UDP для WireGuard |
| `BRUTEFORCE` | `fail2ban` | `fail2ban`, `crowdsec` или `none` |
| `SSH_STRICT_CRYPTO` | `1` | профиль ssh-audit |
| `SSH_TCP_FORWARDING` | `no` | `local`, если нужны туннели `ssh -L` |
| `SUDO_NOPASSWD` | `0` | sudo спрашивает пароль (его задаёт `passwd ADMIN_USER`); `1` только для автоматизации |
| `SAFETY_TIMEOUT` | `10` | минут до автоотката, `0` = выключить |
| `UFW_RESET` | `0` | `1`: стереть старые правила ufw (если сменил порт) |
| `INSTALL_AUDIT_TOOLS` | `0` | поставить `lynis` и `ssh-audit` |

## Как устроено

```
harden.sh
 ├─ validate        имя, порты, CIDR, тип и длина ключа
 ├─ packages        ставит только недостающее
 ├─ user            deploy + authorized_keys + sudoers (visudo -cf)
 ├─ sshd            drop-in 10-hardening.conf → sshd -t → sshd -T (проверка итога)
 ├─ firewall        Debian: ufw deny in. Fedora: firewalld, зона drop
 ├─ bruteforce      fail2ban | crowdsec
 ├─ updates         unattended-upgrades
 ├─ sysctl          /etc/sysctl.d/90-hardening.conf
 └─ restart ssh  →  проверка, что sshd слушает новый порт  →  таймер автоотката
```

- **Идемпотентность.** Каждый файл пишется, только если содержимое отличается. Повторный запуск с теми же настройками печатает `done: 0 change(s)`, это проверяется в CI.
- **sudoers.** Строка `ALL=(ALL:ALL)` — её принимают и классический sudo, и sudo-rs (Ubuntu 25.10+, по умолчанию в 26.04). Файл всегда `root:root` и `0440`. Проверяется только он (`visudo -cf`, а если стоит оригинальный sudo — `visudo.ws`). Голый `visudo -c` на 22.04/24.04 смотрит весь `/etc/sudoers.d` и падает, если чужой файл не `0440`; `visudo` из sudo-rs эти файлы не проверяет, поэтому 26.04 раньше проходил, а 22.04 и 24.04 — нет.
- **Drop-in, а не правка `sshd_config`.** sshd берёт первое найденное значение. Файл `10-hardening.conf` сортируется раньше `50-cloud-init.conf`, где облака часто включают `PasswordAuthentication yes`. После записи скрипт читает итоговый конфиг через `sshd -T` и падает, если пароль всё ещё разрешён.
- **Криптография подбирается под версию OpenSSH.** Список из гайда ssh-audit фильтруется через `ssh -Q`, поэтому один и тот же скрипт работает и на OpenSSH 8.9 (Ubuntu 22.04), и на 10.x.
- **Бэкапы.** Всё, что скрипт меняет, копируется в `/var/backups/vps-hardening/<время>/` с сохранением владельца и прав. Для ufw это файлы правил и политик из `/etc/ufw` и `/etc/default/ufw`, для firewalld — порты и rich-правила зоны `drop`. Откат (`--rollback`) отменяет все запуски, не подтверждённые через `--confirm`, а не только последний.

## Если что-то пошло не так

| Ситуация | Что делать |
|---|---|
| Новый вход не работает, старая сессия жива | `sudo vps-hardening --rollback` возвращает файлы, правила ufw или зоны `drop` в firewalld, членство в `sudo`/`wheel` и ssh.socket |
| Запустил скрипт повторно до `--confirm` | таймер не сбрасывается: он всё равно откатит к состоянию до первого неподтверждённого запуска, как и `--rollback` без аргумента |
| Нужно отменить только последний запуск | `sudo vps-hardening --rollback /var/backups/vps-hardening/<время этого запуска>` |
| Закрыл все сессии и не можешь войти | ничего не делать 10 минут: таймер сам откатит SSH и firewall, потом входи как раньше |
| Таймер отключён (`SAFETY_TIMEOUT=0`) | веб-консоль провайдера (DigitalOcean: Droplet → Access → Recovery Console), затем `vps-hardening --rollback` |
| `sshd -t` упал во время запуска | скрипт сам восстановил прежний конфиг, ssh не перезапускался |
| Сменил `SSH_PORT`, старый порт остался открыт | перезапуск с `UFW_RESET=1` |

Откат не удаляет установленные пакеты и аккаунт `ADMIN_USER`: юзер остаётся, но выбывает из группы `sudo`/`wheel` (запись об этом лежит в бэкапе). Откат к состоянию до конкретного запуска, а не до первого неподтверждённого: `vps-hardening --rollback /var/backups/vps-hardening/<время>`.

## Модель угроз

**Защищает от:** перебора паролей и ботов, входа под root, старой криптографии SSH, случайно открытых портов (БД, Redis, Docker API, RPC ноды), непропатченных пакетов.

**Не защищает от:** уязвимостей в твоём приложении, утечки приватного ключа (используй ключ с паролем или FIDO2 `ed25519-sk`), компрометации провайдера, DDoS.

**Docker обходит ufw и firewalld.** Порт, опубликованный через `-p 5432:5432`, открыт всему интернету, даже если firewall его «закрыл» ([документация Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/)). Если Docker установлен, `harden.sh` закрывает опубликованные порты в цепочке `DOCKER-USER`: из интернета проходят только TCP-порты из `ALLOW_PORTS`, остальное отбрасывается. Правила переприменяются при старте Docker юнитом `vps-hardening-docker.service`. Публиковать админские сервисы лучше всё равно на `127.0.0.1` или IP WireGuard (`-p 127.0.0.1:5432:5432`). `audit.sh` проверяет, что правила на месте, и находит контейнеры на `0.0.0.0`.

**Проверка загрузки.** Релиз подписан контрольными суммами: `make checksums` создаёт `SHA256SUMS`, на сервере проверяйте `sha256sum -c SHA256SUMS`. Ключ репозитория CrowdSec проверяется по закреплённому отпечатку `6A89 E3C2 303A 901A 8899 71D3 376E D532 6E93 CD0C`; если отпечаток изменится, установка остановится.

## Проверка: audit.sh

Ничего не меняет. Печатает PASS/WARN/FAIL и выходит с кодом 1, если есть FAIL, так что его можно ставить в cron или CI.

```bash
sudo ./audit.sh                       # базовые проверки
sudo ./audit.sh --ssh-audit --lynis   # плюс внешний аудит и Lynis hardening index
sudo ./audit.sh --quiet               # только проблемы
```

Что проверяет: итоговый конфиг sshd, политику firewall, fail2ban или CrowdSec, публичные сокеты на опасных портах (5432, 6379, 2375, 8545 и др.), права и проброс `docker.sock`, контейнеры на `0.0.0.0`, лишние UID 0, пустые пароли, автообновления, нужна ли перезагрузка.

## Тесты

```bash
make lint   # shellcheck
make test   # bats, без root и без изменений системы
```

CI (GitHub Actions) на каждом push: shellcheck, bats и настоящий прогон на чистых VM Ubuntu 22.04, 24.04 и 26.04. Там проверяется вход по ключу на новом порту, отказ root и паролю, повторный запуск без изменений, `ssh-audit` без `[fail]` и `--rollback` с восстановлением прежних правил ufw. Отдельный job на Ubuntu 22.04 и 24.04 проверяет сам таймер: запуск с откатом через 2 минуты без `--confirm`, повторный запуск до подтверждения и `--confirm`. Как проверить на дроплете DigitalOcean: [docs/testing.md](docs/testing.md).

## Принципы

Никаких `0.0.0.0/0` просто потому, что так быстрее. Админские сервисы (БД, панели, метрики, RPC) слушают только localhost или WireGuard, наружу торчат только 80/443. Подробно и с источниками: [docs/best-practices.md](docs/best-practices.md).

## Дальше

- `wireguard-admin-network`: отдельный админ-контур, после него `SSH_ALLOW_FROM=10.8.0.0/24`.
- `docker-prod-stack`: app/edge, Caddy, Postgres без публичного порта.

## Лицензия

MIT, см. [LICENSE](LICENSE).
