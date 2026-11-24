# Лучшие практики: инфраструктурное портфолио

Выжимка из известных open-source проектов и стандартов, применённая к `vps-hardening` и следующим репозиториям серии. Звёзды и даты сняты с GitHub API 24.11.2026.

## 1. На кого равняться

| Проект | ★ | Что взять |
|---|---|---|
| [dev-sec/ansible-collection-hardening](https://github.com/dev-sec/ansible-collection-hardening) | 5.5k | Эталон структуры: роли `os_hardening`/`ssh_hardening`, Molecule-тесты на десятке дистрибутивов, отдельные CI-workflow на каждую роль, CHANGELOG, релизы в Galaxy. Проверки вынесены в InSpec-профили [linux-baseline](https://github.com/dev-sec/linux-baseline) и [ssh-baseline](https://github.com/dev-sec/ssh-baseline) |
| [konstruktoid/hardening](https://github.com/konstruktoid/hardening) | 1.9k | Bash-скрипт с конфигом `ubuntu.cfg`, bats-тест на каждый модуль, Vagrantfile, shellcheck в CI, SLSA-подпись. Сам автор пишет в README, что скрипт не идемпотентен и больше не развивается, и советует [Ansible-версию](https://github.com/konstruktoid/ansible-role-hardening). Урок: для одного сервера bash ок, для парка нужен Ansible |
| [CISOfy/lynis](https://github.com/CISOfy/lynis) | 16.8k | Аудит на самом хосте, Hardening index 0–100, конкретные советы. Удобно показывать «было 58 → стало 80» |
| [jtesta/ssh-audit](https://github.com/jtesta/ssh-audit) | 4.4k | Проверка SSH снаружи и [готовые гайды по ОС](https://www.ssh-audit.com/hardening_guides.html). Режим политик (`-P`) годится для CI |
| [docker/docker-bench-security](https://github.com/docker/docker-bench-security) | 9.7k | Проверки по CIS Docker Benchmark. Для `docker-prod-stack` |
| [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) | 15.8k | Fail2ban нового поколения: парсит логи, банит через отдельный bouncer, обменивается блоклистами с сообществом |
| [fail2ban/fail2ban](https://github.com/fail2ban/fail2ban) | 19.1k | Проще и без внешних сервисов. Для одного VPS его хватает |
| [imthenachoman/How-To-Secure-A-Linux-Server](https://github.com/imthenachoman/How-To-Secure-A-Linux-Server) | 32.1k | Лучший учебник: каждая настройка объяснена «зачем». Так же стоит писать README |
| [juanfont/headscale](https://github.com/juanfont/headscale) | 46k | Свой control server Tailscale: ACL-политики «кто куда ходит» в одном файле. Идея для `wireguard-admin-network` |
| [wg-easy/wg-easy](https://github.com/wg-easy/wg-easy) | 27.6k | WireGuard с веб-UI. Удобно, но панель сама становится поверхностью атаки: держи её только внутри VPN |
| [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | 2.9k | Машиночитаемые CIS/STIG-правила (OpenSCAP). Показывает, как выглядит «compliance as code» |
| [ovh/debian-cis](https://github.com/ovh/debian-cis) | 1.1k | CIS для Debian на bash от хостинга: каждый пункт отдельным скриптом с режимами audit/apply |

Стандарты: [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) для Ubuntu/Debian (бесплатный PDF после регистрации; на Ubuntu Pro есть `usg` для автоматического аудита). [Mozilla OpenSSH guidelines](https://infosec.mozilla.org/guidelines/openssh) хороши как объяснение, но список алгоритмов там старый (включает NIST-кривые), так что для криптографии бери гайд ssh-audit.

## 2. Как устроен качественный инфраструктурный репозиторий

1. **README отвечает на 5 вопросов за минуту:** что делает (таблица «было/стало»), как запустить, какие настройки, что будет, если сломалось, от чего не защищает.
2. **Конфиг отделён от кода.** `*.conf.example` в репозитории, настоящий конфиг в `.gitignore`. Конфиг парсится, а не выполняется через `source`.
3. **Идемпотентность.** Повторный запуск ничего не меняет и пишет «0 changes». Это главное, что спрашивают на собеседовании про автоматизацию.
4. **Dry-run.** Сначала показать diff, потом применять. Так же устроены `terraform plan`, `ansible --check`, `netplan try`.
5. **Безопасный откат.** Бэкап + автоматический откат по таймеру, если не подтвердили. Особенно для SSH, firewall и сети.
6. **Тесты трёх уровней:** lint (shellcheck, ansible-lint, `terraform validate`/tflint), unit (bats, Molecule), интеграция на чистой VM (GitHub runner, Vagrant, дроплет на 10 минут).
7. **CI с бейджем** в README. Плюс еженедельный прогон: дистрибутивы обновляются, и скрипт может сломаться сам по себе.
8. **Версии и история:** SemVer-теги, `CHANGELOG.md`, осмысленные коммиты («почему», а не «fix»). Actions закреплены по SHA.
9. **LICENSE** (MIT или Apache-2.0), иначе формально код нельзя использовать.
10. **Модель угроз и ограничения** честно в README. Это и отличает инженера от «набора команд из гайда».

## 3. Принципы безопасности для всей серии

- **Ничего не публикуется по умолчанию.** Наружу только 80/443 (edge) и, если надо, UDP WireGuard. SSH, БД, метрики, панели, RPC доступны только через VPN. Никаких `0.0.0.0/0` ради скорости.
- **Docker обходит ufw** ([документация](https://docs.docker.com/engine/network/packet-filtering-firewalls/)). Публикуй порты на `127.0.0.1` или IP WireGuard, либо правь цепочку `DOCKER-USER` (см. [ufw-docker](https://github.com/chaifeng/ufw-docker)).
- **`docker.sock` = root.** Не пробрасывай его в контейнеры. Если очень нужно (Traefik, мониторинг), ставь [docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy) с доступом только на чтение.
- **Минимум привилегий:** отдельный пользователь на сервис, IAM-политики с конкретными действиями, а не `*`, отдельный deploy-ключ на каждый сервер.
- **Секреты вне репозитория:** `.env` в `.gitignore`, GitHub Actions secrets или SOPS/age. В CI стоит [gitleaks](https://github.com/gitleaks/gitleaks).
- **Бэкап без проверенного восстановления не считается.** В runbook должна быть команда восстановления и дата последней проверки.
- **Обновления автоматически**, перезагрузка по расписанию или вручную по флагу `reboot-required`.

## 4. Как применить к следующим репозиториям

| Репозиторий | Опираться на | Что обязательно показать |
|---|---|---|
| `wireguard-admin-network` | [angristan/wireguard-install](https://github.com/angristan/wireguard-install) (11.4k), ACL-идеи Headscale | Админ-контур `10.8.0.0/24`, peer на каждого человека, AllowedIPs только нужных подсетей, скрипт ротации ключей, после него `SSH_ALLOW_FROM=10.8.0.0/24` |
| `docker-prod-stack` | [Caddy](https://github.com/caddyserver/caddy), [Loki](https://github.com/grafana/loki), docker-bench-security, [Trivy](https://github.com/aquasecurity/trivy) | Edge (Caddy) отдельно от app, Postgres без `ports:`, healthcheck'и, образы в GHCR по SHA, деплой и откат на предыдущий тег одной командой, скан образов Trivy в CI |
| `postgres-backup-restore` | [pgBackRest](https://github.com/pgbackrest/pgbackrest) (4.5k), [WAL-G](https://github.com/wal-g/wal-g) (4.3k) | Бэкапы + WAL в S3-совместимое хранилище, шифрование, **автотест восстановления** в CI (поднять пустой Postgres и восстановить) |
| `eth-rpc-node` | [ethstaker/eth-docker](https://github.com/ethstaker/eth-docker) | Execution + consensus клиент, RPC 8545/8546 и Engine API 8551 только внутри (через VPN или reverse proxy с авторизацией), мониторинг синка, требования к диску |
| `aws-terraform-basics` | [terraform-aws-modules/terraform-aws-vpc](https://github.com/terraform-aws-modules/terraform-aws-vpc), [Checkov](https://github.com/bridgecrewio/checkov) | VPC с приватными подсетями, EC2 без публичного SSH (SSM или bastion через WG), IAM с минимальными правами, S3 с блокировкой публичного доступа, `terraform plan` в CI + Checkov, бюджет-алерт |

## 5. Как подать на GitHub

- Закреплённые (pinned) репозитории: 4–6 штук этой серии.
- Профильный README со схемой: «VPS hardening → WireGuard → Docker stack → бэкапы → нода → AWS», и ссылки.
- В каждом README наверху бейдж CI, таблица «было/стало», схема (Mermaid рендерится прямо на GitHub).
- Вывод `audit.sh`, `ssh-audit` и Lynis «до/после» в `docs/`: цифры убеждают лучше слов.
- Статья на твоём сайте на каждый репозиторий: проблема → решение → результат, со ссылкой на код.
