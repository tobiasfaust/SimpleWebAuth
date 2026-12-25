## Zweck
Dieses Projekt bietet browserbasierte passwortlose Authentifizierung per QR-Code (Magic-Link) oder Login mit persistentem Cookie. Es soll eine einfache Basic-Auth ersetzen.
Falls ein gültiges Authentifizierungs-cookie vorliegt wird man transparent zur Applikation weitergeleitet. Andernfalls muss man sich einmal anmelden um das Cookie zu setzen. Anschließend wird man zur Applikation weitergeleitet.
<br>
Voraussetzungen ist der Betrieb und Konfiguration eines eigenen Apache2 Webservers.

## Installation

1. git clonen:
Das Apache publich html verzeichnis ist `/var/www/html/`
```
git clone https://github.com/tobiasfaust/SimpleWebAuth.git /var/www/SimpleWebAuth/
```
2. Rechte setzen:
```
chown -R www-data:www-data /var/www/SimpleWebAuth/
chmod -R a+X /var/www/SimpleWebAuth/
```
3. secret.key erzeugen
```
umask 077
openssl rand -hex 32 > /var/www/SimpleWebAuth/secret.key
chown www-data:www-data /var/www/SimpleWebAuth/secret.key
chmod 600 /var/www/SimpleWebAuth/secret.key
```
4. PHPMailer installieren
```
apt-get update
apt-get install -y --no-install-recommends git whois openssl ca-certificates composer zip unzip

COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir=/var/www require phpmailer/phpmailer:^6.9 --no-interaction --prefer-dist
chown -R www-data:www-data /var/www
```
5. initialen user setzen um sich im admin bereich einloggen zu können
```
ts="$(date +%s)"
pw_hash="$(mkpasswd --method=bcrypt --rounds=10 'password')"
cat > /var/www/SimpleWebAuth/users/user1.json <<EOF
{"id":"user1","email":"user1@example.com","updated_at":$ts,"cookie_exp_seconds":3600,"last_cookie_created_at":0,"enabled":1,"password_hash":"$pw_hash","last_pw_generated_at":$ts}
EOF
```
## Apache Konfiguration

1. PHP aktivieren, zb. in der `sites-avaliable/00-ssl.conf`:

2. Auth-Middleware aktivieren:
im apache eine neue konfiguration anlegen: `sites-available/20-simplewebauth.conf`
Das lokale Netz ggf anpassen, im beispiel ist es `192.168.10`

3. die zu sichernde interne Applikation für den Apachen konfigurieren: `sites-available/10-fhem.conf`
Für jede weitere interne Applikation kann das 10-fhem beispiel kopiert und als neue Datei angepasst werden.

4. Konfigurationen im apache aktivieren
```
a2ensite 00-ssl 10-fhem 20-simplewebauth
a2enmod ssl headers rewrite proxy_http proxy_html proxy_wstunnel
```

5. Backend-Apps nur intern binden:
```
listen 127.0.0.1:8080
```
... oder zumindest sicherstellen das diese nicht aus dem Internet erreichbar sind

## initiale Admin-Konfiguration

1. <b>WICHTIG</b>: der `/authadmin` Bereich ist ausschliesslich aus dem lokalen Netz ereichbar!
1. Admin öffnet `/authadmin` -> Einstellungen
1. wenn `/authadmin` nicht verfügbar ist, in `20-simplewebauth.conf` das lokale Netz kontrollieren.
1. Emailserver Einstellungen setzen
1. globale Einstellungen setzen, insbesondere `Composer Autoload Pfad` setzen. (siehe _PHP Mailer installation_ -> _working_dir_)
1. Test-Email absenden 

## Benutzerkonfiguration anlegen
1. Admin öffnet `/authadmin` -> Userverwaltung
1. einen neuen User mit korrekter Emailadresse anlegen
1. entweder gleich auf dem Gerät mittels QR-Code Button den Token setzen oder später mittels initialem Login mit dem neuen User
1. aus dem Adminbereich ausloggen
1. wenn das folgende Login mit dem neuen User erfolgreich war, den initialen User im Adminbereich löschen. 

## Nutzung

1. QR-Code für Magic-Link erzeugen
2. iOS scannt → Cookie wird gesetzt
3. Zugriff auf `/fhem` funktioniert automatisch solange der Cookie existiert, gültig und nicht abgelaufen ist

oder

1. einfach die Zielseite aufrufen, zb. https://mein.server.de/fhem
2. Login Seite erscheint -> Zugangsdaten eingeben
3. Zugriff auf `/fhem` funktioniert automatisch solange der Cookie existiert, gültig und nicht abgelaufen ist

## Tests

Die Testsuite benötigt PHP 8 oder neuer mit aktiviertem `proc_open` und
`allow_url_fopen`. Im Projektverzeichnis ausführen:

```sh
php tests/run.php
```

Die Suite prüft unter anderem Benutzerverwaltung, Anmeldung und Cookies,
QR-Login, Passwort-Reset, Einstellungen, Audit und die Frigate-Erweiterung.
Sie startet einen kurzlebigen PHP-Testserver auf `127.0.0.1`, arbeitet mit
einer temporären Kopie und künstlichen Benutzern und ersetzt den
E-Mail-Versand durch einen lokalen Test-Stub. Sie verändert keine produktiven
Daten und versendet keine E-Mails. Die bisherigen Frigate-Tests werden
ebenfalls ausgeführt.

Die Tests prüfen weder die Apache-Zugriffsbeschränkungen und TLS-Konfiguration
noch Browser-Interaktionen oder die Erreichbarkeit externer Dienste. Ein
Fehlschlag wird mit einem Exit-Code ungleich null gemeldet.

## Sicherheit

- HTTPS Pflicht
- Magic-Link Token einmalig (5-15 Minuten gültig)
- Passwort-Reset-Anfragen geben nicht preis, ob ein Benutzer existiert; Fehler
  bei der Zustellung stehen im Serverprotokoll bzw. Audit-Log.
- Nach fünf fehlgeschlagenen Passwortanmeldungen wird die vom Webserver
  gemeldete Client-IP für fünf Minuten gesperrt. Auch unbekannte und
  deaktivierte Benutzer zählen dazu. Während der Sperre zeigt das
  Login-Formular beim Absenden die verbleibende Zeit; bestehende Cookies,
  QR-Anmeldungen und Passwort-Reset-Anfragen sind nicht betroffen.
  Nach Ablauf beginnt eine neue Serie mit fünf Versuchen. Eine erfolgreiche
  Anmeldung vor der nächsten Sperre setzt den Zähler zurück. Benutzer hinter
  derselben IP sind gemeinsam betroffen. `X-Forwarded-For` wird nicht direkt ausgewertet:
  Hinter einem Proxy muss Apache die Client-IP ausschließlich von
  vertrauenswürdigen Proxys übernehmen.
- Der Webserver muss im `audit/`-Verzeichnis Sperrdateien anlegen und
  aktualisieren können. Die Dateien bleiben pro IP bestehen; bei einem
  Speicherfehler wird die Passwortanmeldung sicherheitshalber verweigert und
  der Fehler serverseitig protokolliert.
- In der produktiven PHP-Konfiguration `display_errors = Off`,
  `display_startup_errors = Off` und `log_errors = On` setzen. Das PHP- und
  Apache-Fehlerprotokoll muss für Unbefugte unzugänglich sein.
- Session-Cookie 30 Tage gültig (HMAC-signiert, pro Anfrage validiert)
- Deaktivieren von Usern immer möglich mit sofortiger Wirkung
- Backend nie öffentlich erreichbar
- Admin Bereich nie öffentlich erreichbar
- Audit-Log in `/var/www/SimpleWebAuth/audit/YYYY-MM-DD.log`
- Audit-Log einsehbar unter `/authadmin/index.php` -> `Audit`

## Frigate-Proxy-Anmeldung

Für einen entsprechend konfigurierten Frigate-Reverse-Proxy kann
`validate_auth.php --frigate` bei gültigem Cookie `OK:<Benutzer>:<Rolle>`
ausgeben. Ohne diese Option bleibt die Ausgabe unverändert `OK` oder `BAD`.
Die Benutzerverwaltung bietet pro Benutzer die Frigate-Rollen `viewer` und
`admin` an; bei bestehenden Benutzern ohne Einstellung gilt `viewer`. Ein
Frigate-Benutzerkonto ist bei Proxy-Anmeldung nicht erforderlich.

### Einrichtung mit Apache und Docker Compose

Das Beispiel [`apache-conf/00-ssl-frigate.conf`](apache-conf/00-ssl-frigate.conf)
stellt Frigate auf einer eigenen Subdomain bereit und erwartet:

- DNS und ein HTTPS-Zertifikat für `frigate.example.com`; Namen und
  Zertifikatspfade im Beispiel an die eigene Installation anpassen.
- Apache und Frigate im selben vertrauenswürdigen Docker-Netzwerk, in dem
  Frigate unter dem Namen `frigate` erreichbar ist. Frigate verwendet hier
  TLS auf Port 8971 und läuft am Wurzelpfad `/` (kein `FRIGATE_BASE_PATH`).
- Vor dem Abschalten der Frigate-Anmeldung direkte Freigaben für Port 8971
  entfernen, insbesondere die WAN-Portweiterleitung und das Docker-Portmapping.
  Port 5000 darf ebenfalls nicht öffentlich erreichbar sein.
- Die bestehende SimpleWebAuth-Konfiguration `20-simplewebauth.conf`, damit
  `/auth/` auf die Login-Seiten zeigt. `/authadmin` wird auf der
  Frigate-Subdomain gesperrt; die Benutzerverwaltung bleibt über die bisherige
  Website erreichbar.

1. Ein gemeinsames Proxy-Secret und die Apache-Headerdatei erzeugen.
   Beide Dateien müssen geheim bleiben, gesichert und bei einer Rotation
   gemeinsam ersetzt werden. Das Verzeichnis `secrets/` darf nicht ins
   Repository eingecheckt werden:

   ```sh
   (
     set -euC
     umask 077
     mkdir -p secrets
     if [ -e secrets/FRIGATE_PROXY_AUTH_SECRET ] || [ -e secrets/frigate_proxy_header ]; then
       echo "Proxy-Secrets existieren bereits; nichts überschrieben." >&2
       exit 1
     fi
     openssl rand -hex 32 > secrets/FRIGATE_PROXY_AUTH_SECRET
     printf 'RequestHeader set X-Proxy-Secret "%s" env=FRIGATE_USER\n' \
       "$(tr -d '\r\n' < secrets/FRIGATE_PROXY_AUTH_SECRET)" \
       > secrets/frigate_proxy_header
   )
   ```

2. Die Dateien in der bestehenden Compose-Datei als Secrets ergänzen. Der
   Apache-Prozess muss `frigate_proxy_header` lesen können; bei einem
   nicht als root laufenden Apache gegebenenfalls Eigentümer oder ACL
   entsprechend setzen. Frigate muss sein Secret ebenfalls lesen können.
   Bestehende Secrets und Einstellungen bleiben erhalten.

   ```yaml
   services:
     apache:
       secrets:
         - frigate_proxy_header
     frigate:
       secrets:
         - FRIGATE_PROXY_AUTH_SECRET

   secrets:
     frigate_proxy_header:
       file: ./secrets/frigate_proxy_header
     FRIGATE_PROXY_AUTH_SECRET:
       file: ./secrets/FRIGATE_PROXY_AUTH_SECRET
   ```

3. In Frigates `config.yml` bzw. `config.yaml` ergänzen:

   ```yaml
   auth:
     enabled: false
   proxy:
     auth_secret: "{FRIGATE_PROXY_AUTH_SECRET}"
     header_map:
       user: X-Forwarded-User
       role: X-Forwarded-Groups
     default_role: viewer
   ```

4. Den Frigate-VHost in Apache übernehmen, aktivieren und die Konfiguration
   prüfen. Im bestehenden Website-VHost einen eigenen `ServerName` setzen,
   damit die Namen eindeutig zugeordnet werden. Bei einem Docker-Image muss
   der VHost beim Build kopiert und aktiviert werden; anschließend Apache und
   Frigate mit ihren neuen Einstellungen neu erstellen.

   ```sh
   a2ensite 00-ssl-frigate
   apache2ctl -t
   ```

5. In der SimpleWebAuth-Benutzerverwaltung die Frigate-Rollen setzen und die
   Anmeldung sowie den Kamerazugriff testen. Bestehende Benutzer ohne
   Einstellung sind `viewer`. Ein Frigate-`admin` hat volle Rechte.

Der Reverse-Proxy verwirft eingehende Identitäts- und Rollen-Header und setzt
sie ausschließlich aus der validierten Ausgabe. Frigates Port 8971 darf nicht
direkt aus dem Internet erreichbar sein; die Anmeldung in Frigate selbst ist
in diesem Beispiel deaktiviert. Port 5000 umgeht auch das Proxy-Secret und
darf nur für vertrauenswürdige Dienste erreichbar sein. Das Beispiel authentifiziert das
TLS-Zertifikat des Frigate-Backends nicht und ist für ein vertrauenswürdiges
internes Netzwerk gedacht; in nicht vertrauenswürdigen Netzen muss Apache das
Backend-Zertifikat und dessen Namen überprüfen.