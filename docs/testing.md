# Как тестируется vps-hardening

Три уровня, от быстрого к настоящему.

## 1. Lint и unit-тесты (секунды, без root)

```bash
sudo apt install shellcheck bats openssh-server   # или brew install shellcheck bats-core
make check
```

- `shellcheck --severity=style` по всем скриптам.
- `bats tests/`: валидация ввода, парсинг конфига (и что `$(...)` в нём не выполняется), идемпотентная запись файлов, откат из бэкапа на заглушках `ufw`/`systemctl`/`gpasswd`/`firewall-cmd`/`systemd-run`: файлы, правила ufw, зона `drop`, членство в группах, привязка таймера к первому неподтверждённому запуску.
- Сгенерированный конфиг sshd прогоняется через настоящий `sshd -t` и `sshd -T`: синтаксис валиден, а `PasswordAuthentication yes` после Include не перебивает наш `no`.

## 2. CI на чистых VM (GitHub Actions)

`.github/workflows/ci.yml` на каждый push и раз в неделю (ловит изменения в новых пакетах OpenSSH):

1. **Ubuntu 22.04 / 24.04 / 26.04 (hosted VM):** полный `harden.sh` + `tests/integration.sh` + повторный прогон + `audit.sh`.
2. **Debian 12/13, Fedora, AlmaLinux 9, CentOS Stream 9:** в job `smoke` только `./harden.sh --dry-run` внутри официального Docker-образа (профиль ОС и план без изменений системы). Отдельных GitHub-раннеров под эти дистрибутивы нет; «настоящий» прогон — дроплет/VPS ниже.
3. `tests/integration.sh`: вход по ключу на 2222 + `sudo -n`, отказ root и паролю, на 22 никто не слушает, ufw или firewalld `drop`, fail2ban, `ssh-audit` без `[fail]`;
4. повторный запуск должен напечатать `done: 0 change(s)`;
5. `audit.sh --ssh-audit --lynis` в лог (на Ubuntu в CI);
6. `vps-hardening --rollback` возвращает правила ufw к виду до запуска (перед первым запуском в ufw добавляется своё правило и копия `user.rules` сравнивается после отката), `deploy` больше не в `sudo`;
7. job `rollback` (Ubuntu 22.04 и 24.04) проверяет таймер с настоящим таймаутом: ufw включён до запуска, скрипт запускается с `SAFETY_TIMEOUT=2`, `--confirm` не вызывается. Через таймаут проверяется, что sshd снова на 22, drop-in sshd и sudoers удалены, правила и политики ufw совпадают с копиями, ssh.socket в прежнем состоянии и вход по ключу на 22 работает. Затем: повторный запуск до `--confirm` не сбрасывает таймер, а `--confirm` делает изменения постоянными.

## 3. Настоящий VPS: дроплет DigitalOcean (~$0.01 за прогон)

```bash
doctl compute droplet create harden-test --image debian-12-x64 \
  --size s-1vcpu-1gb --region fra1 --ssh-keys "$(doctl compute ssh-key list --format ID --no-header | head -1)" --wait
IP=$(doctl compute droplet get harden-test --format PublicIPv4 --no-header)

scp harden.sh audit.sh tests/integration.sh ~/.ssh/id_ed25519.pub root@$IP:/root/
ssh root@$IP 'PUBKEY_FILE=/root/id_ed25519.pub SAFETY_TIMEOUT=0 INSTALL_AUDIT_TOOLS=1 /root/harden.sh'

ssh -p 2222 deploy@$IP 'sudo /root/audit.sh --ssh-audit --lynis'
ssh -p 22 root@$IP true          # должно НЕ пустить (порт закрыт)
ssh-audit -p 2222 $IP            # снаружи, с твоей машины

doctl compute droplet delete -f harden-test
```

Повтори с `--image ubuntu-24-04-x64` и `ubuntu-22-04-x64`. Отдельно проверь откат: перед запуском добавь в ufw своё правило (`ufw allow 22/tcp`) и включи его (`ufw enable`), запусти с `SAFETY_TIMEOUT=2`, не подтверждай и убедись, что через 2 минуты снова пускает как раньше, а `ufw status verbose` показывает только твоё правило и прежнюю политику по умолчанию. То же состояние должен вернуть явный `vps-hardening --rollback`.

Проверка `sshd -T` на живой машине: перед запуском создай `/etc/ssh/sshd_config.d/00-test.conf` со строкой `PasswordAuthentication yes`. Скрипт должен остановиться с сообщением `effective PasswordAuthentication is not 'no'`, а файла `10-hardening.conf` в `/etc/ssh/sshd_config.d/` остаться не должно. Запускай с `SAFETY_TIMEOUT=0`, иначе таймер откатит всё сам и результат будет одинаковым в обоих случаях.

## Что уже проверено

24.11.2026 локально (Debian 13, OpenSSH 10.0p2), без запуска `harden.sh` на живой системе:
- `make check`: shellcheck чистый, 11/11 bats;
- сгенерированный конфиг загружен в sshd на отдельном порту: вход по ed25519 работает, пароль и RSA-2048 отклоняются, `ssh-audit` 3.9.0: ни одного `[fail]`, остались только предупреждения про не-постквантовые KEX (curve25519, DH group16/18), которые оставлены для совместимости со старыми клиентами.

Не проверено: полный прогон `harden.sh` на реальном VPS и в CI (ждёт первого push), CrowdSec-режим, таймер автоотката.
