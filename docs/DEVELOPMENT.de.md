# Entwicklung und Betrieb

[English](DEVELOPMENT.md)

Die Anwendung besteht aus Rust und GTK4. Python, Qt, Electron und eine WebView
sind für den Start nicht erforderlich. Die bisherigen verschlüsselten lokalen
Arbeitskopien und die separat gespeicherte Google-Anmeldung bleiben kompatibel.

## Voraussetzungen

- Rust ab **1.92**, Cargo, rustfmt und Clippy; `rust-toolchain.toml` nutzt stable.
- GTK4 ab **4.8**, Fontconfig, Gettext (`msgfmt`) und die üblichen C-Buildwerkzeuge.

Fedora:

```sh
sudo dnf install gcc pkgconf-pkg-config gtk4-devel fontconfig-devel gettext
```

Ubuntu 24.04 / Debian mit GTK4 ab 4.8:

```sh
sudo apt install build-essential pkg-config libgtk-4-dev libfontconfig1-dev gettext
```

Rust kann über [rustup](https://rustup.rs/) installiert werden.

### NixOS-Entwicklungsumgebung

Das separate NixOS-Repository stellt die Shell `safeincloud` bereit. Mit
`direnv` und `nix-direnv` wird er im Projektverzeichnis aktiviert:

```sh
direnv allow
```

Die versionierte `.envrc` erwartet das NixOS-Repository unter `~/nixos`. Liegt
es woanders, `NIXOS_FLAKE_DIR` vor dem Aufruf von direnv auf dessen Verzeichnis
setzen. Die Shell stellt Rust, GTK4, Fontconfig, rust-analyzer und Xvfb bereit;
die Werkzeugversionen folgen dem Lockfile des NixOS-Repositorys. Sie stellt
auch die GTK4-Einstellungsschemas für den Dateiauswahldialog bereit. Rustup ist
nicht erforderlich. Nach Änderungen an der NixOS-Shell direnv neu laden oder
eine neue Shell öffnen; Änderungen an `.envrc` müssen erneut erlaubt werden.
Ohne direnv kann die Shell direkt aus diesem Projektverzeichnis gestartet werden:

```sh
nix develop ~/nixos#safeincloud
```

Für VS Code die Rust-Analyzer-Erweiterung separat installieren und den Editor
aus der aktivierten Shell mit `code .` starten. Bei einer bereits laufenden
VS-Code-Instanz kann stattdessen die direnv-Erweiterung nötig sein, damit die
Erweiterungen die Umgebung erhalten.

## Bauen und starten

```sh
git clone https://github.com/vassiljevnikita-sudo/safeincloud-linux.git
cd safeincloud-linux
cargo build --locked --release
cargo run --locked --release
```

Eine lokale Datei öffnen:

```sh
target/release/safeincloud-linux --vault /pfad/zu/SafeInCloud.db
```

`--demo` öffnet ausschließlich fiktive, temporäre Beispieldaten. In der Demo
können Website-Icons die öffentlichen Beispiel-Websites kontaktieren; die
automatisierte Prüfung `--smoke-test` arbeitet ohne diese Anfragen.

```sh
target/release/safeincloud-linux --demo
./scripts/install.sh
```

Das Installationsskript schreibt standardmäßig nach `~/.local`. Ein anderes
Ziel ist mit `PREFIX=/ziel ./scripts/install.sh` möglich. Das native Programm,
der Menüeintrag, die eingebetteten Originalschriftarten und die Lizenzhinweise
werden gemeinsam installiert. Der Buildpfad berücksichtigt `CARGO_TARGET_DIR`.

Auf Nikitas Laptop bleibt die Installation unter
`/data-ssd/codex-artifacts/safeincloud-linux/installed/native/`; der bestehende
App-Menüeintrag und `~/.local/bin/safeincloud-linux` zeigen auf das Rust-Programm.
Die frühere Python-Installation bleibt lokal als Rückfallkopie erhalten.

## Sprachen

Die Oberfläche und Anwendungsmeldungen folgen der Systemsprache: Deutsch und
Französisch sind verfügbar, andernfalls wird Englisch verwendet. Gettext
beachtet die üblichen Locale-Variablen einschließlich `LC_ALL`, `LC_MESSAGES`,
`LANG` und `LANGUAGE`. Vorhandene Tresordaten bleiben unverändert; Standardnamen
neuer Felder verwenden die aktuelle Sprache.

Die Kataloge `po/fr.po` und `po/de.po` enthalten die Übersetzungen. Cargo
kompiliert sie mit `msgfmt` für Entwicklungsstarts; `scripts/install.sh`
kompiliert und installiert sie unter `$PREFIX/share/locale`. Neue sichtbare
Meldungen einschließlich Pluralformen und Platzhaltern in beiden Katalogen
ergänzen. Die Syntax lässt sich mit `msgfmt --check` prüfen.

## Vollständige Abläufe

- **Entsperren:** bestehende verschlüsselte Arbeitskopie oder lokale `.db` wählen
  und das Masterpasswort lokal eingeben.
- **Bearbeiten:** Eintrag wählen, **Bearbeiten**, Doppelklick oder Strg+E;
  **Speichern** aktualisiert den gleichen verschlüsselten Eintrag samt Backup.
- **Passkeys:** Als Passkey markierte Einträge erhalten ein Symbol und können
  in dieser Oberfläche nicht bearbeitet werden. Anzeigen, Kopieren, Export von
  Anhängen, Favorisieren, Archivieren, Wiederherstellen und Löschen bleiben
  möglich. Das Erstellen oder Verwenden von Passkeys zur Anmeldung wird nicht
  unterstützt.
- **Anhänge:** Die Detailansicht zeigt Dateianhänge. Eingebettete Dateien
  können exportiert oder nach einem ausdrücklichen Export geöffnet werden; das
  Ziel bleibt unverschlüsselt, darf noch nicht existieren und erhält private
  Zugriffsrechte. Externe Anwendungen können Kopien behalten; nach einem Absturz
  während des Exports kann eine private temporäre Datei im Zielordner bleiben.
  Eingebettete Dateien lassen sich im Editor hinzufügen, ersetzen oder entfernen; erst
  **Speichern** übernimmt die Änderungen. Nicht unterstützte und externe
  Dateiverweise werden angezeigt, aber nicht verändert. Dekomprimierte Dateien
  sind auf 64 MiB begrenzt; dasselbe gilt für die gesamte Datenmenge neuer
  Anhänge pro Bearbeitung. Zusätzlich gelten die Datenbankgrenzen. Die
  Kompatibilität mit allen offiziellen Clients und Formaten ist nicht belegt.
- **TOTP:** Felder vom Typ `one_time_password` zeigen den aktuellen Code und
  seine verbleibende Gültigkeit. Ein Klick auf den Code oder die Kopierschaltfläche
  kopiert den aktuellen Code. Im Editor ist der ursprüngliche Schlüssel bzw.
  die URI nur sichtbar, solange das Feld den Fokus hat. Unterstützt werden
  Base32-Schlüssel und `otpauth://totp`-URIs mit SHA1, SHA256 oder SHA512,
  6–8 Stellen und eigener Periode. Ungültige oder nicht unterstützte Werte
  werden gemeldet, ohne den Schlüssel anzuzeigen oder zu kopieren. Die
  Kompatibilität mit allen TOTP-Darstellungen offizieller Clients ist nicht
  nachgewiesen.
- **Ablaufdaten:** In der Seitenleiste **Ablaufdaten** wählen, um aktive
  Einträge anzuzeigen, die bereits abgelaufen sind oder innerhalb von 30 Tagen
  ablaufen. Erkannt werden `expiry`-Felder und passende `date`-Felder. Der
  Status wird angezeigt und nach Datum sortiert. Einträge werden weder
  archiviert noch gelöscht und bleiben direkt bearbeitbar. Bei mehreren
  gültigen Ablaufdaten wird das späteste Datum verwendet.
- **Generator:** Strg+G oder **Generieren** am Passwortfeld. Vier Modi,
  einstellbare Länge und explizites Übernehmen. „Unvergesslich“ verwendet
  standardmäßig sechs zufällige englische Wörter der EFF-Wortliste.
- **Bewertung:** lokale zxcvbn-Musterschätzung. Angezeigte Knackzeiten verwenden
  ein Modell mit 10.000 Versuchen pro Sekunde; Werte über 72 Zeichen werden
  ausdrücklich nicht bewertet.
- **Website-Icons:** direkt per HTTPS von der Website und ihren angegebenen
  Bildhosts, ohne zentralen Favicon-Dienst. Gespeicherte URL-Zugangsdaten,
  Pfade und Abfrageparameter werden nicht weitergegeben. Nur die ersten 512 KiB
  einer Seite werden nach Icon-Links durchsucht. SVG-only-Icons und Websites,
  die nicht erreichbar sind oder den Zugriff verweigern, behalten den
  Buchstaben als Platzhalter.
- **Sperren:** Strg+L, **Sperren** oder fünf Minuten ohne Eingabe. Die Anwendung
  ersetzt den gesamten Sitzungsprozess, auch laufende Netzwerkarbeit. Ausstehende
  Änderungen werden ausschließlich als verschlüsselte Wiederherstellung über
  einen anonymen Dateideskriptor übernommen und erfordern erneut das Passwort.
- **Kopieren:** die eigene Zwischenablage wird nach 30 Sekunden oder beim Sperren
  geleert; inzwischen von anderen Anwendungen kopierte Inhalte bleiben erhalten.

### Debug-XML-Export

In einem Debug-Build (`cargo run --locked`, nicht im regulären Release-Build)
die Datenbank entsperren und im Debug-Menü der Werkzeugleiste den bereinigten
XML-Export wählen. Nach der Warnung einen lokalen Dateinamen wählen. Der
Export liest die auf dem Datenträger gespeicherte verschlüsselte Datenbank mit
der entsperrten Sitzung; ungespeicherte Änderungen sind nicht enthalten. Bei
gesperrter Datenbank und während der Synchronisierung ist er nicht verfügbar.
Nach Bestätigung im Dateiauswahldialog wird eine vorhandene reguläre Datei
atomar ersetzt. Die Datenbank selbst, ihre Hardlinks und symbolische Links als
Ziel können nicht ersetzt werden. Die Klartextdatei wird auch beim Ersetzen mit
privaten Rechten erstellt (0600 unter Linux).

Feldwerte, Notizen, unbekannte Attribute und Texte, Kommentare und Daten von
Verarbeitungsanweisungen werden maskiert, auch in gelöschten Einträgen,
Vorlagen und Erweiterungen. Elemente namens `history` bleiben erhalten, aber
alle ihre Werte und die Werte ihrer Nachfahren einschließlich der Attribute
werden maskiert. Attribute namens `history` werden ebenfalls maskiert.
Außerhalb der Verlaufsdaten bleiben die Attributwerte `id`, `autofill` und
`color` unmaskiert, auch bei Elementen und Attributen mit Namensraum. Element- und
Attributnamen, Namensrauminformationen und Ziele von Verarbeitungsanweisungen
bleiben erhalten. Für den Vergleich
bleiben bekannte Eintrags- und Label-IDs und Namen, Eintragstitel, Feldnamen
und -typen, Label-Verweise sowie boolesche Sichtbarkeits- und
Favoritenmarkierungen erhalten. Andere Attributwerte werden maskiert. Der Export
wird zur besseren Lesbarkeit eingerückt, soweit dies Feld-, Notiz- oder
Label-Verweistext nicht verändert; er beschreibt den XML-Baum, nicht die
ursprüngliche Byte-Darstellung.

**Dies ist keine Anonymisierung.** Alle erhaltenen Namen und Werte, einschließlich
XML-Attributnamen, Namensraum-URIs und Zielen von Verarbeitungsanweisungen,
können selbst Geheimnisse oder persönliche Daten enthalten. Der Abschnitt
[Feldverlauf](FORMAT.md#field-history) beschreibt den Umgang mit alten Werten.
Die Datei vor einer
Weitergabe prüfen und bearbeiten, sicher aufbewahren und nach Gebrauch löschen.
[FORMAT.md](FORMAT.md) beschreibt die gelesenen XML-Daten.

## Google Drive

Ohne Dateiparameter öffnet die App eine bekannte verschlüsselte Arbeitskopie
auch offline. Nach dem Entsperren wird Drive im Hintergrund geprüft. Lokale
Änderungen werden zuerst verschlüsselt gespeichert; ein Versionskonflikt führt
zu einer sichtbaren Meldung und keinem erzwungenen Überschreiben.

Für eine neue Anmeldung **Google Drive verbinden** wählen. Falls noch keine
Originaldatei hinterlegt ist, die offizielle, lokal heruntergeladene
`SafeInCloud.exe` auswählen. Die Anwendung liest ausschließlich die benötigte
Client-Konfiguration, führt die Datei nicht aus und startet eine neue
Browser-Anmeldung mit PKCE und geprüftem Loopback-Callback. Hintergründe stehen
in [GOOGLE_WINDOWS.md](GOOGLE_WINDOWS.md). Proprietäre Zugangskonfigurationen
werden nicht mit der Linux-App verteilt.

Die vorhandenen XDG-Pfade werden weiterverwendet:

- Konfiguration: `$XDG_CONFIG_HOME/safeincloud-linux/`, sonst `~/.config/...`.
- Token: `official-google-token.json`, private Berechtigungen 0600.
- Originaldateipfad: `official-client.json`; Drive-Dateiidentität: `source.json`.
- Verschlüsselte Arbeitskopien und Backups:
  `$XDG_DATA_HOME/safeincloud-linux/vaults/`, sonst `~/.local/share/...`.
- Icon-Cache: ausschließlich Sitzungs-RAM. Die lokal eingebetteten Schriftarten
  dürfen als öffentliche Assets im XDG-Cache liegen.

## Prüfungen

Für die Locale-Tests muss `fr_FR.UTF-8` installiert sein; CI erzeugt sie
ausdrücklich. Die Tests verwenden `LANGUAGE`, um alle Übersetzungen zu prüfen.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo run --locked --no-default-features --example session-boundary
```

Die Kernbibliothek lässt sich ohne GTK-Entwicklungsbibliotheken prüfen:

```sh
cargo test --locked --no-default-features --lib
```

Für die native Oberfläche in einem separaten Testdisplay, zusätzlich `xvfb`
beziehungsweise Fedoras `xorg-x11-server-Xvfb` installieren:

```sh
cargo build --locked
xvfb-run -a env GDK_BACKEND=x11 GSK_RENDERER=cairo G_DEBUG=fatal-criticals \
  target/debug/safeincloud-linux --smoke-test
```

Der Regressionstest für das fokussierte Passwortfeld benötigt ein aktives
grafisches Fenster. Auf einem Desktop oder einem virtuellen Display mit
Fenstermanager ausführen und GTK-Warnungen als fatal behandeln:

```sh
G_DEBUG=fatal-warnings cargo test --locked --bin safeincloud-linux \
  wrong_password_keeps_entry_usable -- --ignored
```

Die GTK-Prüfung öffnet beide Dateiauswahlmodi, bedient Editor und Generator mit
fiktiven Daten und prüft Speichern, erneutes Öffnen, Kopieren und Sperren. Der
separate Prozess-Test prüft das tatsächliche `exec`: alter Heap und alter Worker
verschwinden, verschlüsselte ausstehende Änderungen benötigen erneut das
Masterpasswort. Die Drive-Tests nutzen synthetische Antworten eines lokalen
Testservers, keine echten Token oder Benutzerdateien.

Die Rust-Portierung wurde nicht an der echten Drive-Datei schreibend getestet.
Ein vollständiger Roundtrip aller möglichen XML-Features mit einer laufenden
aktuellen Windows-Anwendung ist weiterhin nicht belegt; siehe
[WRITING.md](WRITING.md) und [FORMAT.md](FORMAT.md).
