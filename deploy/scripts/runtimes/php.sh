#!/usr/bin/env bash
# runtimes/php.sh — install/remove PHP from the Ubuntu archive.
# Called only by hp-runtime.sh (already validated): php.sh install|remove X.Y
# Only the release's own PHP is installed (24.04: 8.3, 26.04: 8.5 —
# distro_php_version); remove also accepts an older 8.x left behind by a
# release upgrade.
# Sites do not use the distribution's phpX.Y-fpm service: every PHP site runs
# its own php-fpm master in its own unit (hp-php-pool.sh + hp-site-unit.sh),
# so the stock service (www pool, 2+ idle workers) is disabled — its config is
# left untouched and "systemctl enable --now phpX.Y-fpm" brings it back.
source "$(dirname "$(readlink -f "$0")")/../lib.sh"
require_root
action=$1 version=$2
[[ $version =~ ^8\.[0-9]$ ]] || die "geçersiz PHP sürümü: ${version}"
distro=$(distro_php_version) || die "bu Ubuntu sürümü desteklenmiyor (PHP yalnızca 24.04 ve 26.04 deposundan)"
v=$version
pkgs=("php$v-fpm" "php$v-cli" "php$v-mysql" "php$v-pgsql" "php$v-sqlite3" "php$v-curl"
  "php$v-mbstring" "php$v-xml" "php$v-zip" "php$v-gd" "php$v-intl" "php$v-bcmath" "php$v-sybase")
# OPcache is a separate package up to 8.4; from 8.5 on it is built in.
[[ $v == 8.[0-4] ]] && pkgs+=("php$v-opcache")
export DEBIAN_FRONTEND=noninteractive

case $action in
  install)
    [[ $v == "$distro" ]] || die "bu sunucuda yalnızca PHP ${distro} (Ubuntu deposu) kurulabilir"
    log "apt-get update"
    apt-get update -q
    log "kuruluyor: ${pkgs[*]} composer"
    apt-get install -y -q --no-install-recommends "${pkgs[@]}" composer
    systemctl disable --now "php$v-fpm.service" >/dev/null 2>&1 || true
    log "dağıtımın php$v-fpm servisi devre dışı (siteler kendi php-fpm süreçlerini çalıştırır)"
    "/usr/sbin/php-fpm$v" -v | head -n1
    "/usr/bin/php$v" -m | tr '\n' ' '
    echo
    ;;
  remove)
    # Only packages that are installed (a release upgrade may have removed
    # some already); composer stays while another PHP is left.
    mapfile -t inst < <(dpkg-query -W -f '${Package} ${db:Status-Status}\n' "${pkgs[@]}" 2>/dev/null | awk '$2 == "installed" {print $1}')
    if ((${#inst[@]} == 0)); then
      log "PHP ${v} paketleri zaten kurulu değil"
    else
      log "kaldırılıyor: ${inst[*]}"
      apt-get remove -y -q "${inst[@]}"
    fi
    log "kaldırıldı (yapılandırma dosyaları /etc/php altında kalır)"
    ;;
  *) die "geçersiz işlem: ${action}" ;;
esac
