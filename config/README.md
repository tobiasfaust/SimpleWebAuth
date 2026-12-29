# Konfigurationsverzeichnis

Dieses Verzeichnis enthält die lokale Konfiguration von SimpleWebAuth:

- `secret.key`: Signierschlüssel für Authentifizierungs-Cookies
- `settings.json`: globale Einstellungen, unter anderem für E-Mail und WebAuthn
- `users/`: Benutzerkonten und zugehörige Passkeys

Diese Dateien werden bei der Einrichtung beziehungsweise im Betrieb erzeugt
und dürfen nicht in Git eingecheckt werden. Der Zugriff auf das Verzeichnis
ist auf den Webserver und Administratoren zu beschränken; es muss außerhalb
des öffentlichen Webverzeichnisses liegen. Backups vertraulich behandeln.

Einrichtung und Migration sind in der [Projekt-README](../README.md)
beschrieben.
