#!/bin/sh
# apply-letsencrypt-services.sh
#
# Obtain a Let's Encrypt certificate for this i-MSCP server's own services and
# use it in place of the self-signed one for:
#   - the mail / FTP services (Postfix, Dovecot, ProFTPd)  -> imscp_services.pem
#   - the control panel (nginx)                            -> <panel vhost>.pem
#
# The certificate is issued for SERVER_HOSTNAME (read from imscp.conf) as an
# ECDSA P-384 key, using certbot with the webroot authenticator and the shared
# ACME challenge directory exposed by the SGW_LetsEncrypt plugin. A certbot
# deploy hook is installed so that every renewal (run by the certbot.timer
# systemd unit) rebuilds the certificate files and reloads/restarts the
# affected services automatically.
#
# Idempotent: re-running it is safe. Nothing host-specific is written to the
# repository; every site value is read from /etc/imscp/imscp.conf at run time.
#
# BRING YOUR OWN CERTIFICATE
#   This tool is opt-in and fully reversible. While it is active it owns the
#   certificate files above (each renewal rewrites them). If you would rather
#   install your own certificate, FIRST disable this tool:
#       sh apply-letsencrypt-services.sh --remove
#   which removes the deploy hook and the certbot lineage so renewals stop
#   touching the files, then set your certificate the usual way (re-run the
#   i-MSCP installer / imscp-reconfigure and choose a self-signed certificate
#   or provide your own certificate/key/CA bundle in the SSL dialog). The
#   original files are backed up on first run (see BACKUP_DIR below), so you
#   can also restore them directly.
#
# Usage:
#   sh apply-letsencrypt-services.sh [-m you@example.com] [-w /acme/webroot] [--staging]
#   sh apply-letsencrypt-services.sh --remove
#
# Options / environment:
#   -m <email>            Registration/notification email (LETSENCRYPT_EMAIL).
#                         If omitted, the account is registered without one.
#   -w <webroot>          ACME webroot (LETSENCRYPT_WEBROOT). Default: the
#                         SGW_LetsEncrypt plugin's webroot, else
#                         /var/www/imscp/acme-challenge.
#   --staging             Use the Let's Encrypt staging CA (test certificate).
#   --remove              Disable the tool: remove the deploy hook and the
#                         certbot lineage. Does not restore files by itself.
set -eu

[ "$(id -u)" = 0 ] || { echo "Run as root." >&2; exit 1; }

LINEAGE_NAME=imscp-letsencrypt-services
IMSCP_CONF=/etc/imscp/imscp.conf
HOOK_DST=/etc/letsencrypt/renewal-hooks/deploy/imscp-letsencrypt-services
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HOOK_SRC="$SCRIPT_DIR/letsencrypt-services-deploy-hook.sh"
CERTBOT="${CERTBOT:-/usr/bin/certbot}"

EMAIL="${LETSENCRYPT_EMAIL:-}"
WEBROOT="${LETSENCRYPT_WEBROOT:-}"
STAGING=
REMOVE=

while [ $# -gt 0 ]; do
    case "$1" in
        -m) EMAIL="${2:-}"; shift 2 ;;
        -w) WEBROOT="${2:-}"; shift 2 ;;
        --staging) STAGING=1; shift ;;
        --remove|--disable|--uninstall) REMOVE=1; shift ;;
        -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

[ -x "$CERTBOT" ] || { echo "certbot not found at $CERTBOT. Enable the SGW_LetsEncrypt plugin or 'apt-get install certbot'." >&2; exit 1; }

# ----- --remove: stop renewals from owning the certificate files -----
if [ -n "$REMOVE" ]; then
    if [ -f "$HOOK_DST" ]; then rm -f "$HOOK_DST" && echo "Removed deploy hook $HOOK_DST"; else echo "Deploy hook already absent."; fi
    if "$CERTBOT" certificates --cert-name "$LINEAGE_NAME" 2>/dev/null | grep -q "$LINEAGE_NAME"; then
        "$CERTBOT" delete --cert-name "$LINEAGE_NAME" --non-interactive && echo "Deleted certbot lineage $LINEAGE_NAME"
    else
        echo "certbot lineage $LINEAGE_NAME already absent."
    fi
    echo
    echo "Done. Renewals will no longer touch the i-MSCP certificate files."
    echo "Set your own certificate by running the i-MSCP installer / imscp-reconfigure"
    echo "(choose self-signed or provide your own certificate in the SSL dialog),"
    echo "or restore the backups under /var/backups/imscp-letsencrypt-services if present."
    exit 0
fi

[ -r "$IMSCP_CONF" ] || { echo "$IMSCP_CONF not readable -- is i-MSCP installed?" >&2; exit 1; }

conf_get() {
    awk -F '=' -v k="$1" '
        { key = $1; sub(/[ \t]+$/, "", key); sub(/^[ \t]+/, "", key) }
        key == k { val = substr($0, index($0, "=") + 1)
                   sub(/^[ \t]+/, "", val); sub(/[ \t]+$/, "", val)
                   print val; exit }
    ' "$IMSCP_CONF"
}

SERVER_HOSTNAME=$(conf_get SERVER_HOSTNAME)
CONF_DIR=$(conf_get CONF_DIR); CONF_DIR=${CONF_DIR:-/etc/imscp}
PANEL_VHOST=$(conf_get BASE_SERVER_VHOST)

[ -n "$SERVER_HOSTNAME" ] || { echo "SERVER_HOSTNAME is not set in $IMSCP_CONF." >&2; exit 1; }

# Resolve the webroot: explicit -w, else the plugin config, else the default.
if [ -z "$WEBROOT" ]; then
    PLUGIN_CFG=/var/www/imscp/gui/plugins/SGW_LetsEncrypt/config.php
    [ -r "$PLUGIN_CFG" ] && WEBROOT=$(sed -n "s/.*'webroot'[^=]*=>[^']*'\([^']*\)'.*/\1/p" "$PLUGIN_CFG" | head -n1)
    WEBROOT=${WEBROOT:-/var/www/imscp/acme-challenge}
fi
[ -d "$WEBROOT/.well-known/acme-challenge" ] || {
    echo "ACME webroot '$WEBROOT/.well-known/acme-challenge' does not exist." >&2
    echo "Enable the SGW_LetsEncrypt plugin (it creates and exposes it) or pass -w <webroot>." >&2
    exit 1
}

# Install the deploy hook from the repo copy next to this script.
[ -r "$HOOK_SRC" ] || { echo "Deploy hook source not found: $HOOK_SRC" >&2; exit 1; }
mkdir -p "$(dirname "$HOOK_DST")"
install -m 0755 "$HOOK_SRC" "$HOOK_DST"
echo "Installed deploy hook: $HOOK_DST"

# Back up the current certificate files once, so the originals can be restored.
BACKUP_DIR=/var/backups/imscp-letsencrypt-services
if [ ! -d "$BACKUP_DIR" ]; then
    mkdir -p "$BACKUP_DIR"; chmod 0700 "$BACKUP_DIR"
    BACKUP_FILES="$CONF_DIR/imscp_services.pem"
    [ -n "$PANEL_VHOST" ] && BACKUP_FILES="$BACKUP_FILES $CONF_DIR/$PANEL_VHOST.pem"
    for f in $BACKUP_FILES; do
        [ -f "$f" ] && cp -a "$f" "$BACKUP_DIR/" && echo "Backed up $f -> $BACKUP_DIR/"
    done
fi

# Issue (or keep) the certificate. --keep-until-expiring avoids needless re-issue.
set -- "$CERTBOT" certonly --webroot -w "$WEBROOT" \
    -d "$SERVER_HOSTNAME" \
    --cert-name "$LINEAGE_NAME" \
    --key-type ecdsa --elliptic-curve secp384r1 \
    --non-interactive --agree-tos --keep-until-expiring
if [ -n "$EMAIL" ]; then set -- "$@" -m "$EMAIL" --no-eff-email; else set -- "$@" --register-unsafely-without-email; fi
[ -n "$STAGING" ] && set -- "$@" --staging

echo "Issuing certificate for $SERVER_HOSTNAME ..."
"$@"

# Build the certificate files now (don't wait for the first renewal).
LIVE="/etc/letsencrypt/live/$LINEAGE_NAME"
[ -d "$LIVE" ] || { echo "Expected live directory $LIVE not found." >&2; exit 1; }
echo "Deploying certificate ..."
RENEWED_LINEAGE="$LIVE" "$HOOK_DST"

echo
echo "Done. $SERVER_HOSTNAME now serves the Let's Encrypt certificate for the"
echo "mail/FTP services and the control panel. Renewal is automatic via the"
echo "certbot.timer unit; the deploy hook restarts the services each time."
echo "To stop using it and install your own certificate:  sh $0 --remove"
