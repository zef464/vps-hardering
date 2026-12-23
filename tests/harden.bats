#!/usr/bin/env bats
# Unit tests: run without root and without touching the system.
# Run: bats tests/

setup() {
  ROOT="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  H="$ROOT/harden.sh"
  ssh-keygen -q -t ed25519 -N "" -C test -f "$BATS_TEST_TMPDIR/id" <<<y >/dev/null
  KEY="$(cat "$BATS_TEST_TMPDIR/id.pub")"
  export KEY H
  # stubs so restore/firewall code never touches the real system
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  for c in ufw systemctl gpasswd firewall-cmd systemd-run; do printf '#!/bin/sh\necho "%s $*" >>"%s/calls"\n' "$c" "$BATS_TEST_TMPDIR" >"$BATS_TEST_TMPDIR/bin/$c"; done
  printf '#!/bin/sh\nexit 0\n' >"$BATS_TEST_TMPDIR/bin/sshd"
  chmod +x "$BATS_TEST_TMPDIR"/bin/*
}

find_sshd() {
  for s in "${SSHD:-}" /usr/sbin/sshd; do [[ -n $s && -x $s ]] && { echo "$s"; return; }; done
  return 1
}

@test "--help and --version work without root" {
  run "$H" --help
  [ "$status" -eq 0 ]
  [[ $output == *"--dry-run"* ]]
  run "$H" --version
  [[ $output =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

@test "refuses to run without a public key" {
  run env -u PUBKEY "$H" --dry-run
  [ "$status" -ne 0 ]
  [[ $output == *"PUBKEY"*"required"* ]]
}

@test "rejects garbage instead of a key" {
  PUBKEY="hello world" run "$H" --dry-run
  [ "$status" -ne 0 ]
}

@test "rejects invalid port, user and CIDR" {
  PUBKEY="$KEY" SSH_PORT=70000 run "$H" --dry-run;      [ "$status" -ne 0 ]
  PUBKEY="$KEY" ADMIN_USER='Bad User' run "$H" --dry-run; [ "$status" -ne 0 ]
  PUBKEY="$KEY" ADMIN_USER=root run "$H" --dry-run;     [ "$status" -ne 0 ]
  PUBKEY="$KEY" SSH_ALLOW_FROM="0.0.0.0/0;rm" run "$H" --dry-run; [ "$status" -ne 0 ]
  PUBKEY="$KEY" ALLOW_PORTS="443" run "$H" --dry-run;   [ "$status" -ne 0 ]
}

@test "strict crypto refuses an RSA-2048 admin key" {
  ssh-keygen -q -t rsa -b 2048 -N "" -f "$BATS_TEST_TMPDIR/rsa" <<<y >/dev/null
  PUBKEY="$(cat "$BATS_TEST_TMPDIR/rsa.pub")" run "$H" --dry-run
  [ "$status" -ne 0 ]
  [[ $output == *"3072"* ]]
}

@test "dry-run changes nothing and shows the plan" {
  PUBKEY="$KEY" run "$H" --dry-run
  [ "$status" -eq 0 ]
  [[ $output == *"would write /etc/ssh/sshd_config.d/10-hardening.conf"* ]]
  [[ $output != *"] wrote "* ]]
}

@test "config file: parsed not executed, env wins, unknown keys rejected" {
  cfg="$BATS_TEST_TMPDIR/h.conf"
  printf 'SSH_PORT=2200\nADMIN_USER="ops"\nWG_PORT=$(touch %s/pwned)\n' "$BATS_TEST_TMPDIR" >"$cfg"
  run bash -c 'source "$H"; load_config "$1"; echo "$SSH_PORT $ADMIN_USER"' _ "$cfg"
  [ "$status" -eq 0 ]
  [ "$output" = "2200 ops" ]
  [ ! -e "$BATS_TEST_TMPDIR/pwned" ]
  run bash -c 'SSH_PORT=2999; source "$H"; load_config "$1"; echo "$SSH_PORT"' _ "$cfg"
  [ "$output" = "2999" ]
  echo 'EVIL=1' >>"$cfg"
  run bash -c 'source "$H"; load_config "$1"' _ "$cfg"
  [ "$status" -ne 0 ]
}

@test "filter_algos drops algorithms the local OpenSSH does not know" {
  run bash -c 'source "$H"; filter_algos cipher "made-up-cipher,aes256-ctr"'
  [ "$status" -eq 0 ]
  [ "$output" = "aes256-ctr" ]
}

@test "OS profile picks the admin group and ssh service" {
  run bash -c '
    source "$H"
    apply_os_profile ubuntu; echo "$OS_FAMILY $SUDO_GROUP $SSH_SERVICE"
    apply_os_profile debian; echo "$SUDO_GROUP"
    apply_os_profile fedora; echo "$OS_FAMILY $SUDO_GROUP $SSH_SERVICE"
    apply_os_profile rhel; echo "$SUDO_GROUP"
    apply_os_profile centos; echo "$SUDO_GROUP"
    apply_os_profile rocky; echo "$SUDO_GROUP"
    apply_os_profile almalinux; echo "$SUDO_GROUP"
  '
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "debian sudo ssh" ]
  [ "${lines[1]}" = "sudo" ]
  [ "${lines[2]}" = "fedora wheel sshd" ]
  [ "${lines[3]}" = "wheel" ]
  [ "${lines[4]}" = "wheel" ]
  [ "${lines[5]}" = "wheel" ]
  [ "${lines[6]}" = "wheel" ]
  run bash -c 'source "$H"; apply_os_profile arch'
  [ "$status" -ne 0 ]
  [[ $output == *"Unsupported OS: arch"* ]]
}

@test "fedora firewall dry-run does not call ufw" {
  run bash -c '
    source "$H"
    apply_os_profile fedora
    DRY_RUN=1 SSH_PORT=2222 SSH_ALLOW_FROM="" ALLOW_PORTS="80/tcp" WG_PORT="" UFW_RESET=0
    BACKUP_DIR="" CHANGED=0 UFW_CHANGED=0
    step_firewall
  '
  [ "$status" -eq 0 ]
  [[ $output == *"firewall-cmd"* ]]
  [[ $output == *"set-default-zone=drop"* ]]
  [[ $output != *"ufw "* ]]
}

@test "uplink_iface skips devices without a NIC (lo has no sysfs device link)" {
  run bash -c '
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    cat >"$BATS_TEST_TMPDIR/bin/ip" <<EOF
#!/bin/sh
case "\$*" in *-6*) ;; *) echo "default dev lo metric 1" ;; esac
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/ip"
    source "$H"; uplink_iface
  '
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "sudoers rule is the form both sudo and sudo-rs accept" {
  run bash -c 'source "$H"; sudoers_rule deploy 1; sudoers_rule ops 0'
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "deploy ALL=(ALL:ALL) NOPASSWD:ALL" ]
  [ "${lines[1]}" = "ops ALL=(ALL:ALL) ALL" ]
}

@test "sudoers check forces 0440 root:root and checks only that file" {
  run bash -c '
    d="$BATS_TEST_TMPDIR/bin"
    mkdir -p "$d"
    cat >"$d/chown" <<EOF
#!/bin/sh
printf "%s\n" "chown \$*" >>"$BATS_TEST_TMPDIR/calls"
exit 0
EOF
    cat >"$d/chmod" <<EOF
#!/bin/sh
printf "%s\n" "chmod \$*" >>"$BATS_TEST_TMPDIR/calls"
exit 0
EOF
    cat >"$d/visudo" <<EOF
#!/bin/sh
printf "%s\n" "visudo \$*" >>"$BATS_TEST_TMPDIR/calls"
exit 0
EOF
    chmod +x "$d/chown" "$d/chmod" "$d/visudo"
    export PATH="$d:$PATH"
    source "$H"
    f="$BATS_TEST_TMPDIR/90-deploy"
    printf "%s\n" "deploy ALL=(ALL:ALL) NOPASSWD:ALL" >"$f"
    check_sudoers "$f"
    cat "$BATS_TEST_TMPDIR/calls"
  '
  [ "$status" -eq 0 ]
  [[ $output == *"chown root:root"* ]]
  [[ $output == *"chmod 0440"* ]]
  [[ $output == *"visudo -cf"* ]]
  [[ $output != *"visudo -c "* && $output != *"visudo -cq"* ]]
}

@test "put_file is idempotent" {
  run bash -c '
    source "$H"
    f="$BATS_TEST_TMPDIR/x.conf"
    put_file "$f" 600 <<<"a=1"; first=$LAST_CHANGED
    put_file "$f" 600 <<<"a=1"; second=$LAST_CHANGED
    echo "$first $second $CHANGED $(stat -c %a "$f")"'
  [ "$status" -eq 0 ]
  [[ ${lines[-1]} == "1 0 1 600" ]]
}

@test "rendered sshd config passes sshd -t and wins over a later PasswordAuthentication yes" {
  sshd_bin=$(find_sshd) || skip "sshd binary not found (set SSHD=/path/to/sshd)"
  d="$BATS_TEST_TMPDIR/ssh"; mkdir -p "$d"
  ssh-keygen -q -t ed25519 -N "" -f "$d/hk" <<<y >/dev/null
  bash -c 'source "$H"; ADMIN_USER=deploy SSH_PORT=2222 SSH_STRICT_CRYPTO=1 SSH_TCP_FORWARDING=no; render_sshd_config' \
    | sed "s:/etc/ssh/ssh_host_ed25519_key:$d/hk:" >"$d/10-hardening.conf"
  # mimic Debian/Ubuntu: Include first, then (cloud-init style) password auth on
  printf 'Include %s/10-hardening.conf\nPasswordAuthentication yes\nPermitRootLogin yes\n' "$d" >"$d/sshd_config"
  run "$sshd_bin" -t -f "$d/sshd_config"
  [ "$status" -eq 0 ]
  run "$sshd_bin" -T -f "$d/sshd_config"
  [[ $output == *"passwordauthentication no"* ]]
  [[ $output == *"permitrootlogin no"* ]]
  [[ $output == *"port 2222"* ]]
}

@test "restore_backup puts files back and removes created ones" {
  run bash -c '
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    source "$H"
    BACKUP_DIR="$BATS_TEST_TMPDIR/backup"; mkdir -p "$BACKUP_DIR"
    old="$BATS_TEST_TMPDIR/etc/old.conf"; new="$BATS_TEST_TMPDIR/etc/new.conf"
    mkdir -p "${old%/*}"; echo original >"$old"
    put_file "$old" 644 <<<"changed"
    put_file "$new" 644 <<<"brand new"
    echo inactive >"$BACKUP_DIR/ufw.state"
    restore_backup "$BACKUP_DIR" >/dev/null
    echo "$(cat "$old") $([[ -e $new ]] && echo exists || echo gone)"'
  [ "$status" -eq 0 ]
  [[ ${lines[-1]} == "original gone" ]]
  grep -q "ufw --force disable" "$BATS_TEST_TMPDIR/calls"
}

@test "restore_groups takes the user out of the group the script added" {
  run bash -c '
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    source "$H"
    d="$BATS_TEST_TMPDIR/backup"; mkdir -p "$d"
    restore_groups "$d"            # nothing recorded: nothing to do
    echo "deploy sudo" >"$d/groups.added"
    restore_groups "$d" >/dev/null
    cat "$BATS_TEST_TMPDIR/calls"'
  [ "$status" -eq 0 ]
  [ "$output" = "gpasswd -d deploy sudo" ]
}

@test "restore_ufw follows the backed-up ufw.conf, or ufw.state in old backups" {
  run bash -c '
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    cat >"$BATS_TEST_TMPDIR/bin/ufw" <<EOF
#!/bin/sh
echo "ufw \$*" >>"$BATS_TEST_TMPDIR/calls"
[ "\$1" = status ] && echo "Status: active"
exit 0
EOF
    source "$H"
    d="$BATS_TEST_TMPDIR/backup"; mkdir -p "$d/etc/ufw"
    echo "ENABLED=yes" >"$d/etc/ufw/ufw.conf"; restore_ufw "$d" >/dev/null
    echo "ENABLED=no" >"$d/etc/ufw/ufw.conf"; restore_ufw "$d" >/dev/null
    rm "$d/etc/ufw/ufw.conf"; echo inactive >"$d/ufw.state"; restore_ufw "$d" >/dev/null
    rm "$d/ufw.state"; restore_ufw "$d" >/dev/null     # firewall step never ran: leave ufw alone
    cat "$BATS_TEST_TMPDIR/calls"'
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "ufw status" ]
  [ "${lines[1]}" = "ufw reload" ]
  [ "${lines[2]}" = "ufw --force disable" ]
  [ "${lines[3]}" = "ufw --force disable" ]
  [ "${#lines[@]}" -eq 4 ]
}

@test "restore_firewalld makes the drop zone match the snapshot" {
  run bash -c '
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    cat >"$BATS_TEST_TMPDIR/bin/firewall-cmd" <<EOF
#!/bin/sh
echo "firewall-cmd \$*" >>"$BATS_TEST_TMPDIR/calls"
case "\$*" in
  *--list-ports) echo "22/tcp 2222/tcp" ;;
  *--list-rich-rules) printf "%s\n" "rule a" "rule b" ;;
esac
exit 0
EOF
    source "$H"
    d="$BATS_TEST_TMPDIR/backup"; mkdir -p "$d"
    echo "22/tcp" >"$d/fw.drop.ports"
    echo "rule a" >"$d/fw.drop.rich"
    restore_firewalld "$d" >/dev/null
    cat "$BATS_TEST_TMPDIR/calls"'
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "firewall-cmd --permanent --zone=drop --add-port=22/tcp" ]
  [ "${lines[1]}" = "firewall-cmd --permanent --zone=drop --list-ports" ]
  [ "${lines[2]}" = "firewall-cmd --permanent --zone=drop --remove-port=2222/tcp" ]
  [ "${lines[3]}" = "firewall-cmd --permanent --zone=drop --add-rich-rule=rule a" ]
  [ "${lines[4]}" = "firewall-cmd --permanent --zone=drop --list-rich-rules" ]
  [ "${lines[5]}" = "firewall-cmd --permanent --zone=drop --remove-rich-rule=rule b" ]
  [ "${lines[6]}" = "firewall-cmd --reload" ]
  [ "${#lines[@]}" -eq 7 ]
}

@test "the timer stays on the backup of the earliest unconfirmed run" {
  run bash -c '
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    source "$H"
    B="$BATS_TEST_TMPDIR"; mkdir -p "$B/a"
    PENDING_FILE="$B/pending" INSTALL_PATH="$B/bin/vps-hardening" SAFETY_TIMEOUT=5 ROLLBACK_UNIT=u
    BACKUP_DIR="$B/a"; arm_safety_timer >/dev/null
    BACKUP_DIR="$B/b"; arm_safety_timer >/dev/null
    echo "pending: $(cat "$PENDING_FILE")"
    echo "target: $(rollback_target "") / $(rollback_target "$B/x")"
    echo "armed for a: $(grep -c -- "--rollback $B/a\$" "$B/calls")"
    clear_pending
    [[ -e $PENDING_FILE ]] || echo "pending cleared"
    echo "$B/gone" >"$PENDING_FILE"
    echo "deleted dir: $(rollback_target "")x"'
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "pending: $BATS_TEST_TMPDIR/a" ]
  [ "${lines[1]}" = "target: $BATS_TEST_TMPDIR/a / $BATS_TEST_TMPDIR/x" ]
  [ "${lines[2]}" = "armed for a: 2" ]
  [ "${lines[3]}" = "pending cleared" ]
  [ "${lines[4]}" = "deleted dir: x" ]
}
