#!/usr/bin/env bash
# =============================================================================
#  vps-inventory.sh — инвентаризация VPS перед разработкой сайта ЕГЭ.
#
#  ТОЛЬКО ЧТЕНИЕ: скрипт ничего не устанавливает, не меняет и не перезапускает.
#  Во внешний интернет не обращается (только к локальному admin API Caddy).
#  Пароли, токены, ключи, bcrypt-хеши и e-mail в конфигах заменяются на <REDACTED>.
#
#  Запуск (лучше под sudo — иначе часть данных, например процессы на портах, не видна):
#      sudo bash vps-inventory.sh > vps-inventory.txt 2>&1
# =============================================================================
set -u
export LC_ALL=C

LIMIT=200

have()    { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n\n#################### %s ####################\n' "$1"; }
sub()     { printf '\n--- %s ---\n' "$1"; }

# Выполнить команду (строкой), показать её и ограничить вывод.
run() {
  printf '$ %s\n' "$1"
  bash -c "$1" 2>&1 | head -n "${2:-$LIMIT}"
}

# Маскировка секретов.
redact() {
  sed -E \
    -e 's/\$2[aby]\$[0-9]{2}\$[A-Za-z0-9.\/]{53}/<BCRYPT-HASH>/g' \
    -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<EMAIL>/g' \
    -e 's/((pass(word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|dsn)[A-Za-z0-9_]*["'\'']?[[:space:]]*[=:[:space:]][[:space:]]*)[^[:space:]]+/\1<REDACTED>/Ig'
}
export -f redact   # чтобы redact был доступен внутри run "... | redact"

# Показать конфиг без комментариев и пустых строк, с маскировкой.
show_file() {
  local f="$1"
  if [ -r "$f" ] && [ -f "$f" ]; then
    sub "$f"
    grep -vE '^[[:space:]]*(#|$)' "$f" | redact | head -n 300
  fi
}

version_of() {
  local bin="$1"
  case "$bin" in
    go)            go version ;;
    caddy)         caddy version ;;
    docker)        docker --version ;;
    node)          node --version ;;
    python3)       python3 --version ;;
    nginx)         nginx -v 2>&1 ;;
    apache2)       apache2 -v 2>&1 | head -1 ;;
    mosquitto)     mosquitto -h 2>&1 | head -1 ;;
    emqx)          emqx version 2>&1 | head -1 ;;
    sqlite3)       sqlite3 --version ;;
    psql)          psql --version ;;
    mysql)         mysql --version ;;
    redis-server)  redis-server --version ;;
    hugo)          hugo version ;;
    ssh)           ssh -V 2>&1 ;;
    *)             "$bin" --version 2>&1 | head -1 ;;
  esac 2>&1 | head -1
}

# -----------------------------------------------------------------------------
section "0. МЕТА"
echo "Дата:            $(date -Is)"
echo "Пользователь:    $(id -un) (uid=$(id -u))"
[ "$(id -u)" -ne 0 ] && echo "ВНИМАНИЕ: запущено без sudo — часть данных будет неполной."

# -----------------------------------------------------------------------------
section "1. ОПЕРАЦИОННАЯ СИСТЕМА"
run "cat /etc/os-release"
run "uname -a"
have hostnamectl && run "hostnamectl"
run "uptime"
have timedatectl && run "timedatectl"
have systemd-detect-virt && run "systemd-detect-virt"

# -----------------------------------------------------------------------------
section "2. ЖЕЛЕЗО"
run "nproc"
have lscpu && run "lscpu | grep -E 'Architecture|Model name|^CPU\(s\)|Thread|Core|Socket|Hypervisor|Virtualization|MHz'"
run "free -h"
have swapon && run "swapon --show"
have lsblk && run "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT"
run "df -hT -x tmpfs -x devtmpfs -x overlay -x squashfs"
run "df -i / | tail -1"
run "cat /proc/loadavg"

# -----------------------------------------------------------------------------
section "3. СЕТЬ"
run "ip -br addr"
run "ip route"
run "grep -E '^(nameserver|search)' /etc/resolv.conf"
sub "Слушающие порты (TCP/UDP)"
if have ss; then run "ss -tulpnH" ; else run "netstat -tulpn"; fi

# -----------------------------------------------------------------------------
section "4. FIREWALL И ЗАЩИТА"
have ufw && run "ufw status verbose"
have nft && run "nft list ruleset" 120
have iptables && run "iptables -S" 80
have ip6tables && run "ip6tables -S" 40
have fail2ban-client && run "fail2ban-client status"
have aa-status && run "aa-status --enabled && echo AppArmor enabled"
have getenforce && run "getenforce"

# -----------------------------------------------------------------------------
section "5. SSH"
if have sshd; then
  run "sshd -T 2>/dev/null | grep -Ei '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|allowusers|allowgroups|maxauthtries)'"
fi

# -----------------------------------------------------------------------------
section "6. ПОЛЬЗОВАТЕЛИ"
run "awk -F: '\$7 !~ /(nologin|false|sync|halt|shutdown)\$/ {print \$1, \"uid=\"\$3, \$6, \$7}' /etc/passwd"
run "getent group sudo wheel admin docker caddy www-data mosquitto"

# -----------------------------------------------------------------------------
section "7. ПАКЕТЫ"
if have apt-mark; then
  run "echo \"Всего установлено: \$(dpkg -l | grep -c '^ii')\""
  run "apt-mark showmanual" 200
  run "ls -l --time-style=long-iso /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists 2>/dev/null | head -3"
  run "apt list --upgradable 2>/dev/null | tail -n +2 | wc -l | xargs echo 'Доступно обновлений:'"
  run "dpkg -l unattended-upgrades 2>/dev/null | grep '^ii' || echo 'unattended-upgrades не установлен'"
elif have dnf; then
  run "dnf repoquery --userinstalled -q" 200
  run "dnf check-update -q | wc -l | xargs echo 'Доступно обновлений:'"
fi
have snap && run "snap list"

sub "Версии инструментов"
for b in caddy go git make gcc docker podman node npm python3 pip3 nginx apache2 \
         mosquitto emqx sqlite3 psql mysql redis-server rsync curl wget jq hugo \
         certbot tmux htop ssh; do
  if have "$b"; then
    printf '%-14s %-32s %s\n' "$b" "$(command -v "$b")" "$(version_of "$b")"
  else
    printf '%-14s %s\n' "$b" "—"
  fi
done
have docker && run "docker compose version"
# Go может быть установлен вручную и не попасть в PATH root'а
for g in /usr/local/go/bin/go /usr/lib/go/bin/go /root/go/bin/go /home/*/go/bin/go /home/*/.local/go/bin/go; do
  [ -x "$g" ] && echo "Найден Go: $g -> $("$g" version 2>&1)"
done

# -----------------------------------------------------------------------------
section "8. SYSTEMD-СЕРВИСЫ"
run "systemctl list-units --type=service --state=running --no-pager --no-legend"
run "systemctl --failed --no-pager --no-legend"
run "systemctl list-timers --no-pager --no-legend"
sub "Пользовательские unit-файлы в /etc/systemd/system"
for f in /etc/systemd/system/*.service; do
  [ -f "$f" ] && [ ! -L "$f" ] && show_file "$f"
done

# -----------------------------------------------------------------------------
section "9. CADDY"
if have systemctl; then
  run "systemctl is-enabled caddy; systemctl is-active caddy"
  run "systemctl cat caddy 2>/dev/null | grep -E '^(ExecStart|User|Group|Environment|EnvironmentFile)'"
fi
have caddy && run "caddy version"
have caddy && run "caddy list-modules --skip-standard 2>/dev/null"
for f in /etc/caddy/Caddyfile /etc/caddy/*.caddy /etc/caddy/conf.d/* /etc/caddy/sites/*; do
  show_file "$f"
done
sub "Сертификаты, которыми управляет Caddy (только имена доменов)"
run "ls -1 /var/lib/caddy/.local/share/caddy/certificates/*/ 2>/dev/null; ls -1 /root/.local/share/caddy/certificates/*/ 2>/dev/null"
if have curl; then
  sub "Активный конфиг через admin API (localhost:2019)"
  printf '$ curl -s localhost:2019/config/\n'
  curl -s --max-time 3 http://localhost:2019/config/ 2>/dev/null | redact | head -c 6000
  echo
fi

# -----------------------------------------------------------------------------
section "10. MQTT"
if have systemctl; then
  run "systemctl list-units --all --no-pager --no-legend | grep -Ei 'mosquitto|emqx|mqtt|nanomq|vernemq|hivemq' || echo 'MQTT-сервис в systemd не найден'"
fi
show_file /etc/mosquitto/mosquitto.conf
for f in /etc/mosquitto/conf.d/*.conf; do show_file "$f"; done
[ -d /etc/emqx ] && run "ls -la /etc/emqx"
sub "Порты MQTT (1883, 8883, 8083, 8084, 9001)"
have ss && run "ss -tlpnH | grep -E ':(1883|8883|8083|8084|9001)\b' || echo 'нет'"

# -----------------------------------------------------------------------------
section "11. ПРОЦЕССЫ НА ПОРТАХ (в т.ч. Go-приложение)"
if have ss; then
  for pid in $(ss -tulpnH 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -un); do
    exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
    [ -z "$exe" ] && continue
    sub "PID $pid"
    echo "exe:   $exe"
    echo "cwd:   $(readlink -f /proc/$pid/cwd 2>/dev/null)"
    echo "user:  $(ps -o user= -p "$pid" 2>/dev/null)"
    echo "cmd:   $(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null | redact)"
    echo "unit:  $(ps -o unit= -p "$pid" 2>/dev/null)"
    echo "ports: $(ss -tulpnH 2>/dev/null | grep "pid=$pid," | awk '{print $1, $5}' | sort -u | tr '\n' ' ')"
    if grep -aq 'Go build ID' "$exe" 2>/dev/null; then
      echo "Go-бинарник: да"
      if have go; then go version -m "$exe" 2>/dev/null | head -8; fi
    fi
  done
fi

# -----------------------------------------------------------------------------
section "12. КОНТЕЙНЕРЫ"
if have docker; then
  run "docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'"
  run "docker images --format 'table {{.Repository}}:{{.Tag}}\t{{.Size}}'"
  run "docker compose ls 2>/dev/null"
else
  echo "Docker не установлен"
fi
have podman && run "podman ps -a"

# -----------------------------------------------------------------------------
section "13. КАТАЛОГИ С ДАННЫМИ"
for d in /var/www /srv /opt /home /root; do
  [ -d "$d" ] && run "du -sh $d/* 2>/dev/null | sort -h | tail -20"
done

# -----------------------------------------------------------------------------
section "14. CRON"
run "crontab -l 2>/dev/null | grep -vE '^\s*(#|$)' | redact || true"
run "ls -1 /etc/cron.d /etc/cron.daily 2>/dev/null"
for u in /var/spool/cron/crontabs/*; do
  [ -f "$u" ] && { sub "crontab $(basename "$u")"; grep -vE '^\s*(#|$)' "$u" | redact; }
done

# -----------------------------------------------------------------------------
section "15. НАГРУЗКА"
run "ps -eo pid,user,%cpu,%mem,rss,etime,comm --sort=-rss | head -20"
have journalctl && run "journalctl --disk-usage"
have journalctl && run "journalctl -p err -b --no-pager -q | tail -30 | redact"

section "ГОТОВО"
echo "Проверьте вывод перед отправкой: секреты маскируются автоматически, но не идеально."
