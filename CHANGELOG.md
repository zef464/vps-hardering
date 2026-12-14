# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии по [SemVer](https://semver.org/lang/ru/).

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
