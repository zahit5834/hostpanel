#!/usr/bin/env bash
# hp-site-dirs.sh — create/delete a site's directory tree.
# Usage: hp-site-dirs.sh create <domain> <site_user>
#        hp-site-dirs.sh delete <domain>
# Layout: /var/www/sites/<domain>/{releases,shared,logs,current->releases/<x>}
# Mode 2750 <site_user>:www-data — setgid so new files keep group www-data (nginx can read static files).
source "$(dirname "$(readlink -f "$0")")/lib.sh"
require_root
action=${1:-}
validate_oneof "$action" create delete

case $action in
  create)
    [[ $# -eq 3 ]] || die "kullanım: $(basename "$0") create <domain> <site_user>"
    dir=$(site_dir "$2") user=$3
    validate_site_user "$user"
    id -u "$user" >/dev/null 2>&1 || die "kullanıcı yok: ${user}"
    install -d -o root -g root -m 0755 "$SITES_ROOT"
    if [[ -e $dir ]]; then
      [[ $(stat -c %U "$dir") == "$user" ]] || die "dizin zaten var ve başka kullanıcıya ait: ${dir}"
    fi
    # Only the site root is made by root (its parent is root-owned); every
    # entry inside it is created by the site user, who owns the tree and could
    # otherwise swap a name for a symlink between root's check and use.
    [[ -e $dir ]] || install -d -o "$user" -g www-data -m 2750 "$dir"
    [[ -d $dir && ! -L $dir ]] || die "site dizini oluşturulamadı: ${dir}"
    for d in "$dir/releases" "$dir/shared" "$dir/logs"; do
      site_user_dir "$user" "$d" 2750
    done
    ph="$dir/releases/00000000-000000"
    site_user_dir "$user" "$ph" 2750
    if [[ ! -e $ph/index.html ]]; then
      (umask 027 && runuser -u "$user" -- tee -- "$ph/index.html" >/dev/null <"$HP_TEMPLATES/pages/coming-soon.html") ||
        die "yer tutucu sayfa yazılamadı"
    fi
    if [[ ! -e $dir/current && ! -L $dir/current ]]; then
      runuser -u "$user" -- ln -s -- "releases/00000000-000000" "$dir/current"
    fi
    log "dizinler hazır: ${dir}"
    ;;
  delete)
    [[ $# -eq 2 ]] || die "kullanım: $(basename "$0") delete <domain>"
    dir=$(site_dir "$2")
    if [[ -d $dir ]]; then
      rm -rf --one-file-system -- "$dir"
      log "silindi: ${dir}"
    else
      log "dizin yok: ${dir}"
    fi
    ;;
esac
