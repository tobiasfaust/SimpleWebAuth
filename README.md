## Zweck
Dieses Projekt bietet browserbasierte Anmeldung mit Passwort, optionalem
Passkey und persistentem Cookie. Es soll eine einfache Basic-Auth ersetzen.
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
3. Konfigurationsverzeichnis und secret.key erzeugen
```
install -d -o www-data -g www-data -m 700 /var/www/SimpleWebAuth/config /var/www/SimpleWebAuth/config/users
umask 077
openssl rand -hex 32 > /var/www/SimpleWebAuth/config/secret.key
chown www-data:www-data /var/www/SimpleWebAuth/config/secret.key
chmod 600 /var/www/SimpleWebAuth/config/secret.key
```
4. PHP-Erweiterungen und Composer installieren
```
apt-get update
apt-get install -y --no-install-recommends git openssl ca-certificates composer zip unzip php-mbstring
```
5. Composer-Abhängigkeiten (Twig, PHPMailer und WebAuthn) installieren:

SWA benötigt PHP 8 oder neuer mit den Erweiterungen `mbstring` und
`openssl`. Composer installiert die Abhängigkeiten im SWA-Projektverzeichnis:

```
COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir=/var/www/SimpleWebAuth install --no-dev --no-interaction --prefer-dist --no-scripts --no-plugins
```

Im Docker-Beispiel werden die Abhängigkeiten beim Image-Build installiert.
Die Abhängigkeiten sind in `composer.json` definiert. Die beim Installieren
erzeugte `composer.lock` und `vendor/` gehören nicht zum Git-Repository.
Ohne eingecheckte Lockdatei können spätere Builds neuere kompatible Versionen
verwenden. Ein vorhandener separater PHPMailer-Autoload-Pfad kann
weiterverwendet werden. Der in den globalen Einstellungen gesetzte
`autoload_path` wird für PHPMailer, WebAuthn und Twig berücksichtigt.
Für Twig werden bei Bedarf auch die üblichen lokalen `vendor/`-Pfade geprüft.

6. Erste Anmeldung öffnen und den initialen Administrator im angezeigten
Formular anlegen. Die Ersteinrichtung ist nur bei leerem `config/users/`
und ausschließlich von `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
`127.0.0.1` oder `::1` aus möglich. PHP-Sessions und das `audit/`-Verzeichnis
müssen für den Webserver beschreibbar sein. Danach mit dem selbst gewählten
Passwort anmelden. Mail und Passkeys benötigen Composer; die Erstanlage,
Passwortanmeldung und Einstellungen benötigen für die Darstellung Twig.
Ein ungültiger konfigurierter Composer-Pfad verhindert die Darstellung nicht,
sofern Twig über einen lokalen `vendor/`-Pfad verfügbar ist. Fehlende
Abhängigkeiten müssen vor dem ersten Aufruf installiert werden.

Bei einer bestehenden
Installation muss vor der Aktualisierung mindestens ein ausdrücklich
berechtigter Benutzer das Feld `"swa_admin": true` in seiner Benutzerdatei
erhalten. Die SWA-Administratorrolle ist unabhängig von der Frigate-Rolle.

7. Für Passkeys in der bestehenden `config/settings.json` einen zusätzlichen
   `webauthn`-Abschnitt ergänzen, ohne vorhandene Einstellungen zu entfernen:

```json
"webauthn": {
  "rp_id": "example.com",
  "origins": ["https://www.example.com", "https://frigate.example.com"]
}
```

RP-ID und Origins an die eigenen Domains anpassen. Jede erlaubte Origin muss
explizit aufgeführt sein und HTTPS verwenden. Die RP-ID muss zur Domain jeder
Origin passen und für bereits registrierte Passkeys unverändert bleiben.
PHP-Sessions müssen im Apache-Container funktionieren und ihr Speicherort
muss für den Webserver beschreibbar sein.

Bei einer Aktualisierung des langlebigen Apache-RewriteMaps nach Prüfung der
Konfiguration Apache kontrolliert neu laden. Ein Neubau allein aktualisiert
die Dateien im bereits vorhandenen Volume nicht.

### Bestehende Konfiguration verschieben

Vor der Aktualisierung Apache stoppen und `users/`, `secret.key` und
`settings.json` vertraulich sichern. Wenn `config/` noch nicht existiert,
die bestehenden Daten einmalig verschieben:

```sh
cd /var/www/SimpleWebAuth
test ! -e config && test -d users && test -f secret.key && test -f settings.json \
  || { echo "Migration abgebrochen: Quelldaten oder Ziel prüfen" >&2; exit 1; }
install -d -o www-data -g www-data -m 700 config
mv users secret.key settings.json config/
```

Benutzer, Passkeys und `secret.key` unverändert übernehmen; keinen neuen
Schlüssel erzeugen. Falls `settings.json` bisher nicht existiert, diese nach
Prüfung der Installation über die Administration neu anlegen. Den
Webserver-Benutzer und die Rechte gegebenenfalls an die Installation anpassen.
Danach Apache starten und Anmeldung sowie Administration prüfen.

`config/` enthält vertrauliche Benutzerdaten und Einstellungen und ist von Git
ausgeschlossen. Der Zugriff ist auf den Webserver und Administratoren zu
beschränken; Backups müssen vertraulich behandelt werden. Das Verzeichnis muss
außerhalb des öffentlichen Webverzeichnisses bleiben. Ein Docker-Mount
verdeckt den bisherigen Verzeichnisinhalt: Vorher alle Daten sichern und den
Inhalt des neuen Volumes samt Berechtigungen überprüfen. Tokens und Audit-Daten
liegen außerhalb von `config/`.

### Docker-Beispiel

Das Beispiel in `docker-compose/` lädt beim Image-Build den aktuellen Stand
des GitHub-Standardbranches über Docker BuildKit und installiert SWA samt
Composer-Abhängigkeiten unter `/opt/SimpleWebAuth`. Es benötigt keine lokale
SWA-Arbeitskopie als Build-Kontext. Nicht gepushte Änderungen sind im Image
nicht enthalten. Nur Konfiguration und Audit-Daten werden
eingebunden; Tokens und PHP-Sessions gehen beim Neuerstellen verloren. Der
Port 18443 ist ausschließlich an `127.0.0.1` gebunden. Das Beispiel ist nicht
für eine direkte Freigabe ins Internet vorgesehen.

Für eine neue lokale Testinstallation im Verzeichnis `docker-compose/`:

```sh
(
set -eu
sudo install -d -o 33 -g 33 -m 700 /srv/SimpleWebAuth/config \
  /srv/SimpleWebAuth/audit /srv/SimpleWebAuth/certs
if sudo test -e /srv/SimpleWebAuth/certs/privkey.pem ||
   sudo test -e /srv/SimpleWebAuth/certs/fullchain.pem; then
  echo "Zertifikat existiert bereits; nichts überschrieben." >&2
  exit 1
fi
sudo openssl req -x509 -newkey rsa:3072 -nodes -days 30 \
  -keyout /srv/SimpleWebAuth/certs/privkey.pem \
  -out /srv/SimpleWebAuth/certs/fullchain.pem \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost'
sudo chown 33:33 /srv/SimpleWebAuth/certs/privkey.pem /srv/SimpleWebAuth/certs/fullchain.pem
sudo chmod 600 /srv/SimpleWebAuth/certs/privkey.pem
docker compose up -d --build
)
```

Das selbstsignierte Zertifikat ist nur für lokale Tests geeignet und muss im
Browser als vertrauenswürdig eingerichtet werden. Für andere Hosts und
öffentliche Installationen sind gültige Zertifikate, passende Origins und eine
Netzbeschränkungen für `/authadmin` erforderlich.

Beim Image-Build wird ein zufälliger Schlüssel erzeugt. Beim ersten
Start kopiert Docker ihn und das leere Benutzerverzeichnis in das benannte
Konfigurationsvolume.
Ein bereits befülltes Volume bleibt unverändert; die Host-Verzeichnisse müssen
vorher existieren. Konfiguration und Audit-Daten liegen physisch unter
`/srv/SimpleWebAuth/config` bzw. `/srv/SimpleWebAuth/audit`.

Nach dem Start `https://localhost:18443/authadmin/` öffnen und den ersten
Administrator wie oben beschrieben anlegen. Für Passkeys
die WebAuthn-Einstellungen wie oben beschrieben setzen; für dieses lokale
Beispiel sind RP-ID `localhost` und Origin `https://localhost:18443`.

Der beim Build erzeugte Schlüssel bleibt auch im Image und Build-Cache
enthalten. Daher Image und Cache vertraulich behandeln, nicht veröffentlichen
und nicht für getrennte Installationen wiederverwenden. Ein erneuter Build
kann zwischengespeicherte Schichten verwenden; ein neues Image ändert außerdem
keinen Schlüssel in einem bestehenden Volume. Konfiguration, Audit-Daten und
das Zertifikat samt privatem Schlüssel regelmäßig vertraulich sichern.

## Apache Konfiguration

Eine vollständige Beispielkonfiguration für HTTPS, die SWA-Aliase und die
Authentifizierungsprüfung befindet sich in `docker-compose/apache.conf`.
Die Pfade und die Zugriffsbeschränkung müssen zur eigenen Installation passen.
Ein optionales FHEM-Proxybeispiel liegt unter
`docker-compose/examples/fhem.conf.example` und ist nicht automatisch aktiviert.
Backend-Apps nur intern binden, beispielsweise:

```
listen 127.0.0.1:8080
```
... oder zumindest sicherstellen das diese nicht aus dem Internet erreichbar sind

## initiale Admin-Konfiguration

1. <b>WICHTIG</b>: der `/authadmin` Bereich ist ausschliesslich aus dem lokalen Netz und für ausdrücklich berechtigte SWA-Administratoren erreichbar!
1. Admin öffnet `/authadmin` -> Einstellungen
1. wenn `/authadmin` nicht verfügbar ist, die Apache-Zugriffsbeschränkung kontrollieren.
1. Emailserver Einstellungen setzen
1. globale Einstellungen setzen; der Composer-Autoload-Pfad ist nur bei einer separaten Installation anzupassen.
1. Test-Email absenden 

## Benutzerkonfiguration anlegen
1. Admin öffnet `/authadmin` -> Userverwaltung
1. einen neuen User mit korrekter Emailadresse anlegen
1. unter **Zugelassene Apps** eine Domain mit Pfad pro Zeile freigeben.
1. der Benutzer meldet sich mit seinem Passwort an
1. aus dem Adminbereich ausloggen
1. wenn der initiale Administrator ersetzt werden soll, zuerst einem anderen
   Benutzer die SWA-Administratorrolle geben und dessen Anmeldung prüfen. Erst
   dann kann dieser Administrator den initialen Benutzer löschen.

### Benutzerverwaltung

Die Benutzerverwaltung zeigt eine gemeinsame umrandete Hauptkarte. Oben
wird jeder Benutzer als Karteireiter angezeigt: Der aktive Reiter ist normal,
inaktive Reiter sind grau. Bei Platzmangel werden weitere, nicht überlappende
Reihen ohne vertikalen Zwischenraum gebildet. Jede Reihe nimmt so viele Reiter
auf, wie anhand der tatsächlichen Namensbreiten einschließlich Innenabständen
hineinpassen. Volle Reihen schließen links und rechts bündig mit der Hauptkarte
ab. Jede zweite Reihe erhält nach Möglichkeit schmalere Endreiter für den
Versatz; dafür werden weder Namen verkleinert noch Plätze freigehalten.
Unvollständige Reihen behalten namensbreite Reiter.
Die Reihe des ausgewählten Benutzers rückt direkt an die Hauptkarte. Auch ein
zuvor oben liegender Reiter ist dadurch nach dem Auswählen mit seinem Inhalt
verbunden, ohne Abstand oder Trennlinie. Die übrigen Reihen behalten ihre
relative Reihenfolge. Eine unvollständige Reihe kann dabei oberhalb der aktiven
Reihe stehen. Die Pfeiltasten folgen weiterhin der ursprünglichen
Benutzerreihenfolge, unabhängig von der Position der aktiven Reihe.
Reihen und Breiten werden beim Ändern der Fenstergröße sowie nach dem Nachladen
neu berechnet.
Ein einzelner überlanger Benutzername wird innerhalb seines Reiters umgebrochen,
damit er auch auf kleinen Bildschirmen in die Hauptkarte passt.
Die Reiter sind auch mit Pfeiltasten sowie Pos1/Ende
bedienbar. Beim Wechsel werden aktuelle Informationen und der Bearbeitungsdialog
per HTTP im Hintergrund geladen, ohne die ganze Seite neu zu laden.
Die rechts herausragenden Symbole für Aktivieren/Deaktivieren, Löschen und
Bearbeiten besitzen Hilfetexte und gelten ausschließlich für den aktiven
Benutzer. Benutzerdaten, Zeitstempel sowie Passkey-Anzahl und -Link sind auf
der Karte nur lesbar.

Bearbeiten öffnet einen vertikal aufgebauten Dialog. E-Mail, Cookie-Laufzeit,
Frigate-Rolle, Status, SWA-Administratorrolle, MFA und zugelassene Apps werden
gemeinsam validiert und gespeichert. Historische Zeitstempel
bleiben unveränderlich. Das Passwort bleibt als `******` maskiert und wird nur
nach Aktivierung über das Stiftsymbol geändert. Abbrechen verwirft die Eingaben.
Passkeys werden ausschließlich über den Link auf der Hauptkarte verwaltet.
Auch Anlegen, Speichern, Aktivieren/Deaktivieren und Löschen aktualisieren die
Reiter und Hauptkarte ohne Seitenneuladen. Nach dem Anlegen wird der neue
Benutzer ausgewählt, nach dem Löschen der erste verbleibende. Ladefehler werden
mit einer Wiederholen-Schaltfläche angezeigt. Falls nach einer erfolgreichen
Änderung das Nachladen fehlschlägt, bleiben die veralteten Aktionen bis zum
erfolgreichen erneuten Laden gesperrt. Eine Änderung der eigenen MFA-Einstellung
erfordert weiterhin eine erneute Anmeldung. Die Kommunikation dieser Seite
verwendet HTTP-Anfragen, keinen zusätzlichen WebSocket-Dienst.

Der letzte aktive SWA-Administrator darf weder gelöscht noch deaktiviert werden
oder seine Administratorrolle verlieren. Die entsprechenden Bedienelemente sind
deaktiviert; die API prüft diese Einschränkungen ebenfalls unter einer gemeinsamen
Sperre. Der angemeldete Administrator kann sich weiterhin auch bei mehreren
Administratoren nicht selbst löschen, deaktivieren oder seine Rolle entfernen.

### MFA mit Passkeys

Ein SWA-Administrator öffnet bei einem Benutzer **Passkeys**, registriert dort
mindestens einen Passkey auf dem Gerät des Benutzers und aktiviert anschließend
die MFA-Checkbox. Mehrere Passkeys können registriert werden; bei aktivem MFA
ist das Entfernen des letzten Passkeys nicht möglich. Nur SWA-Administratoren
können Passkeys verwalten und MFA aktivieren oder im Notfall deaktivieren.
Im Bearbeiten-Dialog erläutern Fragezeichensymbole die SWA-Administratorrolle
und MFA: Die Hilfetexte erscheinen bei Mauszeigerkontakt oder Tastaturfokus
als kleine Overlays, ohne Platz im Dialog zu belegen.
Ohne registrierten Passkey bleibt die MFA-Checkbox deaktiviert; ein dauerhaft
sichtbarer roter Hinweis erklärt die fehlende Voraussetzung.
Passkeys können bei der Registrierung benannt und später umbenannt werden.
Ohne Eingabe wird ein Standardname wie „Passkey 1“ vergeben. Das Anlagedatum
wird angezeigt, sofern es gespeichert ist; bestehende Passkeys bleiben nutzbar.

Bei aktivem MFA sind **Passwort und Passkey** erforderlich; eine lokale
Benutzerprüfung am Gerät ist verpflichtend. Der Browser bietet gegebenenfalls
die Anmeldung mit einem anderen Gerät per QR-Code an. Darstellung und
Verfügbarkeit hängen von Browser, Betriebssystem und Geräten ab.
Falls die Registrierung per QR-Code nicht abgeschlossen wird, kann sie direkt
auf dem Gerät des Benutzers oder mit einem anderen Browser versucht werden.
Ein auf dem iPhone registrierter Passkey kann anschließend auch für die
Anmeldung am PC per QR-Code verwendet werden, sofern der Browser dies anbietet.

Beim Aktivieren und Deaktivieren werden bestehende Anmeldungscookies dieses
Benutzers ungültig. Passwort-Reset ist für Benutzer mit
aktivem MFA gesperrt; ältere Reset-Links bleiben auch nach dem Deaktivieren
ungültig.

## Nutzung

1. einfach die Zielseite aufrufen, zb. https://mein.server.de/fhem
2. Login Seite erscheint -> Zugangsdaten eingeben
3. Zugriff auf `/fhem` funktioniert mit gültigem Cookie, wenn das Ziel für den Benutzer freigegeben ist.

### Zielfreigaben

Neue und bestehende Benutzer haben zunächst **keine** Zielfreigaben. In der
Benutzerverwaltung werden unter **Zugelassene Apps** Ziele einzeln pro Zeile
eingetragen, zum Beispiel:

```text
frigate.example.com/
www.example.com/fhem
www.example.com/xyz
```

`/fhem` erlaubt genau diesen Pfad und Pfade darunter, aber nicht `/fhem2`.
`/` erlaubt alle Pfade der Domain. Leer lassen sperrt alle Ziele. Einträge
enthalten weder `https://`, Port, Wildcards, Query noch Fragment; eine Domain
ohne Pfad entspricht `/`. Die Domain ist der kanonische Apache-`ServerName`,
nicht ein `ServerAlias`; Freigaben gelten für alle Ports dieses Servernamens.
Internationale Domainnamen sind als ASCII/Punycode einzutragen.
Mehrdeutig kodierte Pfade, doppelte Schrägstriche und Punktsegmente werden
abgewiesen. Änderungen gelten beim nächsten Request, auch für vorhandene
Cookies. Der lokale SWA-Adminzugriff unter `/authadmin` ist unabhängig von
diesen Freigaben.

Die Prüfung gilt für die aufgerufene URL. Andere URLs, interne Umschreibungen
oder Proxys können zum selben Backend führen; sie müssen bei der Vergabe
berücksichtigt und Backend-Direktzugriffe separat gesperrt werden.

**Bei einer Aktualisierung:** Jeder geschützte VHost muss die aktuelle
RewriteMap-Integration aus den Beispielen übernehmen, einschließlich
`UseCanonicalName On`, `SERVER_NAME` im Map-Schlüssel und Behandlung von
`DENY` als 403. `/auth` muss auf SWA zeigen und `/authadmin` ausschließlich
für die SWA-Administration reserviert oder gesperrt sein. Nicht integrierte
VHosts werden nicht geschützt. Nach Konfigurationsprüfung Apache neu laden:
Alte RewriteMap-Prozesse prüfen Zielfreigaben bis dahin nicht. Fehlende
Freigaben sperren auch bestehende Benutzer; zuerst dem Administrator über
`/authadmin` die gewünschten Ziele zuweisen.

## Backend und Twig-Frontend

Die PHP-Einstiegspunkte in `public/` und `admin/` verarbeiten Anfragen,
prüfen Berechtigungen und bereiten Daten vor. HTML liegt ausschließlich in
`templates/`, auch die Passwort-Reset-Mail und die Seite für verweigerten
Zugriff. `common/templates.php` lädt Twig und rendert explizit übergebene
Daten; Templates haben keinen direkten Zugriff auf Cookies oder Dateien.

- `templates/base.html.twig`: gemeinsames HTML-Grundgerüst.
- `templates/layouts/`: Layouts für öffentliche Seiten und Administration.
- `templates/components/`: wiederverwendbare Formulare, Meldungen und
  Verwaltungsbausteine.
- `templates/public/`, `templates/admin/`, `templates/email/`: Seiten und Mail.
- `templates/language/deu.json`, `templates/language/eng.json`: deutsche und
  englische Texte für Templates, Backend-Meldungen und Browserlogik.

Die Sprachauswahl neben dem Logout zeigt Flagge, ISO-639-2-Kürzel (`DEU`,
`ENG`) und einen Dropdown-Pfeil. Auf öffentlichen Formularseiten ist derselbe
Baustein ebenfalls verfügbar. Die Auswahl wird per POST über
`/auth/language.php` in einem sicheren, HTTP-only Cookie für ein Jahr
gespeichert; die aktuelle Seite einschließlich Query-Parametern bleibt
erhalten. Ohne Auswahl wird Deutsch verwendet.

Sprachdateien sind flache JSON-Mappings mit projektweit eindeutigen,
hierarchischen Schlüsseln, beispielsweise
`admin.user.header.username` oder `admin.user.header.frigaterole`.
Alle Sprachen müssen dieselben Schlüssel und Platzhalter enthalten.
Neue Texte in beiden Dateien ergänzen; Twig verwendet
`t('admin.user.header.username')`, PHP `language_text(...)` und
JavaScript `swaI18n.text(...)`. Dynamische Werte werden über `{name}`-Platzhalter
eingesetzt, nicht durch HTML in den Sprachdateien. Fehlende Schlüssel oder
Platzhalter führen zu einem expliziten Fehler. Für Browsermeldungen werden
nur die zur jeweiligen Seite gehörenden Texte bereitgestellt.

Twig verwendet automatisches HTML-Escaping und strikte Variablenprüfung.
Daten werden unescaped vom Backend übergeben; kein `raw` für Benutzerdaten.
Browserlogik liegt in separaten JavaScript-Dateien. Dynamische Werte erhält
sie über HTML-`data`-Attribute, nicht über PHP-generierte Inline-Skripte.
Die bisherigen URLs, Formularfelder, CSRF-Prüfungen und JSON-APIs bleiben
unverändert. `templates/` und `vendor/` müssen außerhalb der öffentlichen
Apache-Verzeichnisse bleiben. Der Template-Cache ist deaktiviert, sodass
Änderungen in der Entwicklungsinstanz direkt sichtbar sind.

## Tests

Die Testsuite benötigt PHP 8 oder neuer mit `openssl`, `mbstring`, aktiviertem
`proc_open` und `allow_url_fopen` sowie die per Composer installierten
Abhängigkeiten. Im Projektverzeichnis ausführen:

```sh
php tests/run.php
```

Liegt `vendor/` außerhalb des Projektverzeichnisses, den Pfad für die Tests
über `SWA_TEST_VENDOR_DIR` angeben:

```sh
SWA_TEST_VENDOR_DIR=/opt/php/vendor php tests/run.php
```

Beim Docker-Beispiel aus `docker-compose/` stattdessen:

```sh
docker compose run --rm --entrypoint php apache /opt/SimpleWebAuth/tests/run.php
```

Einzelne Themen können auch gemeinsam ausgewählt werden, beispielsweise:

```sh
php tests/run.php webauthn admin
```

Verfügbare Themen: `common`, `users`, `login`, `setup`, `reset`, `admin`,
`webauthn`, `frigate`, `targets` und `templates`.

Die `templates`-Suite prüft Twig-Kompilierung, Escaping, die Trennung von
PHP und HTML, die ausgelagerten Browser-Skripte sowie Sprachauswahl,
Mapping-Konsistenz und englische Seiten, Meldungen und E-Mails.
Der ergänzende DOM-Test benötigt Node.js und `jsdom`. Beide sind im
Entwicklungsimage vorhanden:

```sh
docker compose exec -T apache-dev node /opt/SimpleWebAuth/tests/language_dom_test.js
```

Er prüft das Dropdown einschließlich Escape/Außenklick sowie übersetzte
Browsermeldungen mit den tatsächlich gerenderten Twig-Seiten und JavaScript-Dateien.

Die Suite ist thematisch in Dateien für Benutzer, Ersteinrichtung, Anmeldung,
Passwort-Reset, Administration, WebAuthn und Frigate aufgeteilt. Sie prüft
unter anderem Passkey-Registrierung und -Anmeldung mit einem simulierten
Authenticator, Benutzerverwaltung, Anmeldung und Cookies,
Passwort-Reset, Einstellungen, Audit und die Frigate-Erweiterung.
Sie startet einen kurzlebigen PHP-Testserver auf `127.0.0.1`, arbeitet mit
einer temporären Kopie und künstlichen Benutzern und ersetzt den
E-Mail-Versand durch einen lokalen Test-Stub. Sie verändert keine produktiven
Daten und versendet keine E-Mails. Die bisherigen Frigate-Tests werden
ebenfalls ausgeführt.

Die `targets`-Tests starten zusätzlich einen isolierten Apache auf einem
lokalen Port und benötigen Apache, mod_php und `setsid`. Der lokale PHP-Testserver
simuliert die HTTPS-Umgebung; die Tests prüfen weder die produktive
Apache-Konfiguration und TLS-Konfiguration noch echte
Browser-Interaktionen, iOS oder Hybrid-QR und die Erreichbarkeit externer
Dienste. Ein Fehlschlag wird mit einem Exit-Code ungleich null gemeldet.

## Sicherheit

- HTTPS Pflicht
- Die Ersteinrichtung und `/authadmin` sind auf private IPv4-Netze und
  Loopback beschränkt. Wenn `config/users/` geleert wird, ist die
  Ersteinrichtung erneut möglich. Das Verzeichnis und seine Backups schützen.
- Die Prüfung verwendet `REMOTE_ADDR`, niemals ungeprüfte Forwarding-Header.
  Proxys oder Docker-Portweiterleitungen dürfen externe Clients nicht als
  vertrauenswürdige private Adresse erscheinen lassen. Zugriff gegebenenfalls
  zusätzlich am Netzwerkrand beschränken.
- Passwort-Reset-Anfragen geben nicht preis, ob ein Benutzer existiert; Fehler
  bei der Zustellung stehen im Serverprotokoll bzw. Audit-Log.
- Nach fünf fehlgeschlagenen Passwort- oder serverseitigen Passkey-Prüfungen wird die vom Webserver
  gemeldete Client-IP für fünf Minuten gesperrt. Auch unbekannte und
  deaktivierte Benutzer zählen dazu. Während der Sperre zeigt das
  Login-Formular beim Absenden die verbleibende Zeit; bestehende Cookies,
  Passwort-Reset-Anfragen sind nicht betroffen.
  Nach Ablauf beginnt eine neue Serie mit fünf Versuchen. Eine erfolgreiche
  vollständige Anmeldung vor der nächsten Sperre setzt den Zähler zurück;
  ein richtiges Passwort allein reicht bei aktivem MFA nicht aus. Ein lokaler
  Geräteabbruch zählt nicht als Fehlversuch. Benutzer hinter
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
`validate_auth.php --frigate` bei gültigem Cookie und freigegebenem Ziel
`OK:<Benutzer>:<Rolle>` ausgeben. Ohne diese Option lautet eine Freigabe `OK`;
bei verweigertem Ziel lautet die Ausgabe `DENY`, bei fehlender Anmeldung `BAD`.
Die Benutzerverwaltung bietet pro Benutzer die Frigate-Rollen `viewer` und
`admin` an; bei bestehenden Benutzern ohne Einstellung gilt `viewer`. Ein
Frigate-Benutzerkonto ist bei Proxy-Anmeldung nicht erforderlich.

### Einrichtung mit Apache und Docker Compose

Das optionale Beispiel
[`docker-compose/examples/frigate.conf.example`](docker-compose/examples/frigate.conf.example)
stellt Frigate auf einer eigenen Subdomain bereit und erwartet:

- DNS und ein HTTPS-Zertifikat für `frigate.example.com`; Namen und
  Zertifikatspfade im Beispiel an die eigene Installation anpassen.
- Apache und Frigate im selben vertrauenswürdigen Docker-Netzwerk, in dem
  Frigate unter dem Namen `frigate` erreichbar ist. Frigate verwendet hier
  TLS auf Port 8971 und läuft am Wurzelpfad `/` (kein `FRIGATE_BASE_PATH`).
- Vor dem Abschalten der Frigate-Anmeldung direkte Freigaben für Port 8971
  entfernen, insbesondere die WAN-Portweiterleitung und das Docker-Portmapping.
  Port 5000 darf ebenfalls nicht öffentlich erreichbar sein.
- Eine SimpleWebAuth-Aliaskonfiguration wie in `docker-compose/apache.conf`,
  damit `/auth/` auf die Login-Seiten zeigt. `/authadmin` wird auf der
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

5. In der SimpleWebAuth-Benutzerverwaltung die Frigate-Domain freigeben, die Frigate-Rollen setzen und die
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