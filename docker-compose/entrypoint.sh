#!/bin/sh
set -eu
umask 077

case "$SWA_SERVER_NAME" in
    ''|*[!A-Za-z0-9.-]*)
        echo "SWA_SERVER_NAME muss ein Hostname ohne Schema, Port oder Pfad sein." >&2
        exit 1
        ;;
esac

config=/opt/SimpleWebAuth/config
certs=/etc/apache2/swa-certs
mkdir -p "$config/users"

if [ ! -e "$config/secret.key" ]; then
    if [ -n "$(ls -A "$config/users")" ] || [ -e "$config/settings.json" ]; then
        echo "SWA-Schluessel fehlt in einer bestehenden Konfiguration; Backup wiederherstellen." >&2
        exit 1
    fi
    openssl rand -hex 32 > "$config/secret.key"
fi
if [ ! -s "$config/secret.key" ] || [ ! -r "$config/secret.key" ]; then
    echo "SWA-Schluessel ist leer oder nicht lesbar." >&2
    exit 1
fi

if [ ! -e "$certs/fullchain.pem" ] && [ ! -e "$certs/privkey.pem" ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 30 \
        -keyout "$certs/privkey.pem" -out "$certs/fullchain.pem" \
        -subj "/CN=$SWA_SERVER_NAME" -addext "subjectAltName=DNS:$SWA_SERVER_NAME"
    echo "Selbstsigniertes Testzertifikat erzeugt. Fuer den Produktivbetrieb ein gueltiges TLS-Zertifikat verwenden." >&2
fi
if [ ! -s "$certs/fullchain.pem" ] || [ ! -r "$certs/fullchain.pem" ] \
    || [ ! -s "$certs/privkey.pem" ] || [ ! -r "$certs/privkey.pem" ]; then
    echo "TLS-Zertifikat oder privater Schluessel fehlt, ist leer oder nicht lesbar." >&2
    exit 1
fi

exec "$@"
