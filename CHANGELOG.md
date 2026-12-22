# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии по [SemVer](https://semver.org/lang/ru/).

## [0.3.1] - 2026-12-22

### Исправлено
- `--rollback` возвращает исходные правила ufw: в бэкап копируются `/etc/ufw/*.rules`, `/etc/ufw/ufw.conf` и `/etc/default/ufw`. Раньше запоминалось только, был ли ufw включён, поэтому правила скрипта (`deny incoming`, `limit` на SSH, `logging low`) оставались, а при `UFW_RESET=1` прежние правила терялись.
- То же для firewalld: порты и rich-правила зоны `drop` и зона по умолчанию (в том числе постоянная) возвращаются при откате.
- Откат убирает `ADMIN_USER` из группы `sudo`/`wheel`, если его туда добавил скрипт. Аккаунт и домашняя папка остаются.
- Повторный запуск до `--confirm` больше не отменяет таймер первого запуска. Таймер привязан к первому неподтверждённому бэкапу (файл `pending` в каталоге бэкапов), и `--rollback` без аргумента откатывает к состоянию до него.
- При ошибке проверки `sshd -T` прежний конфиг восстанавливается, как и при ошибке `sshd -t`.
- Установка копии скрипта для таймера берёт путь из `BASH_SOURCE`, поэтому функции скрипта можно вызывать после `source` в тестах.

### Добавлено
- CI: job `rollback` на Ubuntu 22.04 и 24.04 с настоящим таймером (раньше в CI был `SAFETY_TIMEOUT=0`), проверка восстановления правил ufw в job `integration`; unit-тесты отката ufw, firewalld, групп и таймера.
- `.gitattributes`: файлы репозитория всегда с переводами строк LF.

## [0.3.0] - 2026-12-15

### Добавлено
- Профиль ОС в начале работы: `/etc/os-release`, затем `apply_os_profile`. Debian/Ubuntu используют группу `sudo`, ufw и unattended-upgrades. Fedora, RHEL, CentOS, Rocky и AlmaLinux используют группу `wheel`, firewalld (зона `drop`) и `dnf-automatic`. На клонах RHEL для fail2ban ставится EPEL.

### Изменено
- `audit.sh` и `tests/integration.sh` смотрят firewalld и таймер `dnf-automatic`, если это не Debian/Ubuntu.
- CrowdSec по-прежнему ставится только на Debian/Ubuntu.
- CI: полный прогон на Ubuntu 22.04/24.04/26.04; для Debian 12/13, Fedora, AlmaLinux 9 и CentOS Stream 9 — только `harden.sh --dry-run` в контейнерах (у GitHub нет VM под эти ОС; полный прогон — на своём VPS, см. `docs/testing.md`).

## [0.2.1] - 2026-12-14

### Исправлено
- sudoers на Ubuntu 22.04/24.04. `visudo -c` у классического sudo проверяет каждый файл в `/etc/sudoers.d` и завершается с ошибкой, если чужой drop-in не `0440` и не `root:root`. С Ubuntu 25.10 `visudo` — это sudo-rs: он смотрит только `/etc/sudoers`, поэтому 26.04 проходил. Теперь проверяется только наш файл (`visudo -cf`, при наличии — `visudo.ws`), права принудительно `0440` `root:root`, правило в форме `ALL=(ALL:ALL)`, которую понимают оба sudo.

## [0.2.0] - 2026-11-24

### Добавлено
- Конфиг-файл `harden.conf` (KEY=VALUE, парсится, не выполняется), `--dry-run` с diff, `--confirm`, `--rollback`.
- Бэкапы изменённых файлов и таймер автоотката SSH/firewall (`SAFETY_TIMEOUT`).
- Криптография SSH по гайду ssh-audit с фильтром под локальную версию OpenSSH, удаление DH-moduli < 3072, `RequiredRSASize 3072`.
- `SSH_ALLOW_FROM`: SSH только с VPN-подсети или доверенных IP.
- CrowdSec как альтернатива fail2ban (`BRUTEFORCE=crowdsec`).
- `audit.sh`: PASS/WARN/FAIL, код выхода, опасные публичные порты, Docker, аккаунты, `--lynis`, `--ssh-audit`.
- Тесты bats, интеграционный скрипт, GitHub Actions (shellcheck, bats, прогон на Ubuntu 22.04/24.04/26.04).
- LICENSE (MIT), CHANGELOG, `docs/best-practices.md`, `docs/testing.md`.

### Изменено
- ufw больше не сбрасывается при каждом запуске (только с `UFW_RESET=1`).
- При ошибке `sshd -t` прежний конфиг восстанавливается автоматически.
- Итоговый конфиг проверяется через `sshd -T`, а не только синтаксис.
- fail2ban явно ставится с `python3-systemd` и читает журнал systemd: на Debian 12 по умолчанию нет `/var/log/auth.log`.

### Исправлено
- Пример запуска в README: `$(cat ~/.ssh/...)` внутри одинарных кавычек выполнялся на сервере, а не на твоей машине.

## [0.1.0] - 2026-11-18
- Первая версия: пользователь с ключом, sshd, ufw, fail2ban, unattended-upgrades, sysctl, учёт ssh.socket на Ubuntu 22.10+.
