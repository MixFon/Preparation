#!/usr/bin/env bash
# =============================================================================
#  harden.sh — базовая защита VPS (Ubuntu 24.04).
#
#  Что делает (по шагам, каждый можно повторять — скрипт идемпотентный):
#    1. Проверки: root, есть SSH-ключи, бэкап конфигов в /root/harden-backup-<дата>.
#    2. journald: лимит 200 MB на диске, сжатие старых журналов.
#    3. ufw: запрет входящих, кроме 22 (с rate limit), 80, 443/tcp, 443/udp, 8883.
#    4. fail2ban: бан IP после 5 неудачных входов по SSH (1 час, повторно — неделя).
#    5. SSH: только ключи, root — только по ключу, MaxAuthTries 3.
#    6. Обновление пакетов (без перезагрузки — её делаете сами).
#
#  Запуск:  sudo bash harden.sh            — всё
#           sudo bash harden.sh --no-upgrade — всё, кроме обновления пакетов
#
#  Откат (через веб-консоль провайдера, если вдруг потеряли доступ):
#     rm /etc/ssh/sshd_config.d/00-hardening.conf && systemctl reload ssh
#     ufw disable
# =============================================================================
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a          # needrestart сам перезапустит службы после обновлений

DO_UPGRADE=1
[ "${1:-}" = "--no-upgrade" ] && DO_UPGRADE=0

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32m✓\033[0m %s\n' "$*"; }
die()  { printf '\n\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# -----------------------------------------------------------------------------
step "1. Предварительные проверки"
[ "$(id -u)" -eq 0 ] || die "Нужен root: sudo bash $0"
grep -q '^VERSION_ID="24.04"' /etc/os-release || echo "    ! Скрипт писался для Ubuntu 24.04 — проверьте результат внимательно"

KEYS=/root/.ssh/authorized_keys
[ -s "$KEYS" ] && grep -qE '^(ssh-|ecdsa-|sk-)' "$KEYS" \
  || die "В $KEYS нет SSH-ключей. Вход по паролю отключать НЕЛЬЗЯ — сначала добавьте ключ (ssh-copy-id)."
ok "SSH-ключей у root: $(grep -cE '^(ssh-|ecdsa-|sk-)' "$KEYS")"

BACKUP=/root/harden-backup-$(date +%Y%m%d-%H%M%S)
mkdir -p "$BACKUP"
cp -a /etc/ssh "$BACKUP/" 2>/dev/null || true
cp -a /etc/ufw "$BACKUP/" 2>/dev/null || true
cp -a /etc/systemd/journald.conf* "$BACKUP/" 2>/dev/null || true
cp -a /etc/fail2ban "$BACKUP/" 2>/dev/null || true
ok "Бэкап конфигов: $BACKUP"

# -----------------------------------------------------------------------------
step "2. journald: ограничение размера журналов"
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/10-size.conf <<'EOF'
[Journal]
SystemMaxUse=200M
SystemKeepFree=1G
RuntimeMaxUse=50M
MaxRetentionSec=1month
EOF
systemctl restart systemd-journald
journalctl --vacuum-size=200M >/dev/null 2>&1 || true
ok "$(journalctl --disk-usage)"

# -----------------------------------------------------------------------------
step "3. Firewall (ufw)"
apt-get update -qq
apt-get install -y -qq ufw >/dev/null
sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
ufw default deny incoming  >/dev/null
ufw default allow outgoing >/dev/null
ufw default deny routed    >/dev/null
ufw limit 22/tcp   comment 'SSH (rate limit)' >/dev/null
ufw allow 80/tcp   comment 'HTTP (Caddy, ACME)' >/dev/null
ufw allow 443/tcp  comment 'HTTPS (Caddy)' >/dev/null
ufw allow 443/udp  comment 'HTTP/3 (Caddy)' >/dev/null
ufw allow 8883/tcp comment 'MQTT TLS (Mosquitto)' >/dev/null
ufw --force enable >/dev/null
ok "ufw включён"
ufw status verbose | sed 's/^/    /'

# -----------------------------------------------------------------------------
step "4. fail2ban"
apt-get install -y -qq fail2ban python3-systemd >/dev/null
cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
backend  = systemd
banaction = ufw
bantime  = 1h
findtime = 10m
maxretry = 5
# свои адреса никогда не банить (добавьте домашний IP через пробел при желании)
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port    = 22

# повторные нарушители — бан на неделю
[recidive]
enabled  = true
backend  = auto
logpath  = /var/log/fail2ban.log
banaction = ufw
bantime  = 1w
findtime = 1d
maxretry = 3
EOF
systemctl enable --now fail2ban >/dev/null 2>&1
systemctl restart fail2ban
sleep 2
fail2ban-client status | sed 's/^/    /'

# -----------------------------------------------------------------------------
step "5. SSH: только ключи"
# В Ubuntu для sshd действует ПЕРВОЕ найденное значение, а файлы из sshd_config.d
# подключаются в начале sshd_config. Имя 00-… гарантирует приоритет над 50-cloud-init.conf.
cat > /etc/ssh/sshd_config.d/00-hardening.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PermitEmptyPasswords no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
EOF
sshd -t || { rm -f /etc/ssh/sshd_config.d/00-hardening.conf; die "Ошибка в конфиге sshd — изменения отменены"; }
systemctl reload ssh
sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|maxauthtries) ' | sed 's/^/    /'
ok "SSH перечитал конфиг. Текущая сессия НЕ разрывается."

# -----------------------------------------------------------------------------
if [ "$DO_UPGRADE" -eq 1 ]; then
  step "6. Обновление пакетов (может занять несколько минут)"
  apt-get -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade
  apt-get -y -qq autoremove
  ok "Пакеты обновлены"
else
  step "6. Обновление пакетов пропущено (--no-upgrade)"
fi

# -----------------------------------------------------------------------------
step "Итог"
CUSTOM_UNITS=$(find /etc/systemd/system -maxdepth 1 -name '*.service' -type f -printf '%f\n' 2>/dev/null | sed 's/\.service$//')
for s in caddy mosquitto postgresql ssh fail2ban $CUSTOM_UNITS; do
  printf '    %-22s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null || true)"
done
if [ -f /var/run/reboot-required ]; then
  printf '\n\033[1;33m    ! Требуется перезагрузка (новое ядро/библиотеки). Сделайте её, когда удобно: reboot\033[0m\n'
fi
echo
echo "    Бэкап: $BACKUP"
echo "    НЕ закрывайте эту сессию, пока не проверите новый вход по SSH из другого окна."
