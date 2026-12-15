# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии по [SemVer](https://semver.org/lang/ru/).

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
