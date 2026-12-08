#!/bin/sh
# letsencrypt-services-deploy-hook.sh
#
# certbot deploy hook for the i-MSCP *server services* certificate.
#
# apply-letsencrypt-services.sh installs this script as
#   /etc/letsencrypt/renewal-hooks/deploy/imscp-letsencrypt-services
# certbot runs every script in that directory after each successful issuance
# or renewal (the certbot.timer systemd unit runs "certbot renew"), with
# RENEWED_LINEAGE set to the live directory of the renewed certificate.
#
# This hook acts ONLY on the dedicated services lineage
# ('imscp-letsencrypt-services'); any other lineage (e.g. the per-domain
# lineages managed by the SGW_LetsEncrypt plugin) is ignored, so this hook and
# the plugin's own deploy hook coexist without interfering.
#
# For our lineage it rebuilds the combined i-MSCP certificate files
# (private key + full chain) used by the mail/FTP services and the control
# panel, then reloads/restarts the services that read them. It is deliberately
# self-contained (POSIX sh + systemctl); it does not boot the i-MSCP backend.
#
# This file is deployed as-is. DO NOT put host-specific values in it: every
# site-specific value is read from /etc/imscp/imscp.conf at run time.
set -eu

LINEAGE_NAME=imscp-letsencrypt-services

# Only handle our own lineage.
[ "$(basename "${RENEWED_LINEAGE:-}")" = "$LINEAGE_NAME" ] || exit 0

IMSCP_CONF=/etc/imscp/imscp.conf
[ -r "$IMSCP_CONF" ] || { echo "$IMSCP_CONF not readable" >&2; exit 1; }

# Read a scalar key from the imscp.conf "Key = Value" file.
conf_get() {
    awk -F '=' -v k="$1" '
        { key = $1; sub(/[ \t]+$/, "", key); sub(/^[ \t]+/, "", key) }
        key == k { val = substr($0, index($0, "=") + 1)
                   sub(/^[ \t]+/, "", val); sub(/[ \t]+$/, "", val)
                   print val; exit }
    ' "$IMSCP_CONF"
}

CONF_DIR=$(conf_get CONF_DIR); CONF_DIR=${CONF_DIR:-/etc/imscp}
PANEL_VHOST=$(conf_get BASE_SERVER_VHOST)

KEY="$RENEWED_LINEAGE/privkey.pem"
FULLCHAIN="$RENEWED_LINEAGE/fullchain.pem"
[ -f "$KEY" ] && [ -f "$FULLCHAIN" ] || {
    echo "Renewed lineage $RENEWED_LINEAGE is missing privkey.pem/fullchain.pem" >&2
    exit 1
}

# Write "<private key><full chain>" atomically to $1, matching the layout and
# permissions (root:imscp 0640) of the i-MSCP self-signed certificate files.
install_pem() {
    target="$1"
    [ -n "$target" ] || return 0
    tmp="$target.new.$$"
    ( umask 027; cat "$KEY" "$FULLCHAIN" > "$tmp" )
    chown root:imscp "$tmp" 2>/dev/null || true
    chmod 0640 "$tmp"
    mv -f "$tmp" "$target"
    echo "Updated $target"
}

# Mail and FTP services certificate.
install_pem "$CONF_DIR/imscp_services.pem"
# Control panel certificate (nginx), when a panel vhost is configured.
[ -n "$PANEL_VHOST" ] && install_pem "$CONF_DIR/$PANEL_VHOST.pem"

# Reload/restart the services that use these certificates. Only touch units
# that are actually active; never fail the hook because a service is absent.
reload_svc() { systemctl is-active --quiet "$1" 2>/dev/null && systemctl reload "$1" 2>/dev/null || true; }
restart_svc() { systemctl is-active --quiet "$1" 2>/dev/null && systemctl restart "$1" 2>/dev/null || true; }

reload_svc  postfix
restart_svc dovecot
restart_svc proftpd
reload_svc  nginx

exit 0
