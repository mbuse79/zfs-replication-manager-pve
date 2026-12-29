# Herkunft und Wiederverwendung

Upstream: https://github.com/mbuse79/zfs-manager-pve
Verwendeter unveränderter Commit: f286c2ef920cfacbdfabc1015c37ee098115cb45.
Copyright 2026 BuMaVory ZFS Manager contributors. AGPL-3.0-only. Dieses abgeleitete Projekt wird ebenfalls unter AGPL-3.0-only bereitgestellt; unveränderte Lizenz in LICENSE.

| ZRM-Datei | ZFSM-Ursprung | Übernahme / Änderung |
|---|---|---|
| package/usr/lib/pve-zfs-replication-manager/vendor/zfsm_capacity.py | src/zfsm_capacity.py | Byte-identische Übernahme; verwendet wird der strikte Poolparser. ZRM normalisiert die ausgelieferten Alarmstufen auf 80/90 %. |
| package/usr/lib/pve-zfs-replication-manager/vendor/pve_hooks.py | src/patch_nav.py | source_scope und write_atomic unverändert extrahiert; notwendige Imports/Konstanten hinzugefügt, Testhost-/Installationslogik nicht übernommen. |
| package/usr/lib/pve-zfs-replication-manager/vendor/display_helpers.js | src/previous_patch.py, HELPERS | HTML-Escaping und IEC-Byteformatierung unverändert extrahiert; ZFSM-eigene Integrationsmarkierungen entfernt, lokale ZRM-Closure. |
| package/usr/lib/pve-zfs-replication-manager/integration.py | src/universal.py / patch_nav.py | Abgeleitetes Muster für strukturelle Prüfung, eigene GUI-/API-Blöcke, atomare Writes, Backups und schonende Entfernung. Kein Kopieren der ZFSM-Registrierung. |
| package/usr/lib/pve-zfs-replication-manager/PVE/API2/ZFSReplicationManager.pm | ZFSSnapshotViewer.pm | Adaptiertes natives RESTHandler-/Sys.Audit-/bounded-helper-Muster; eigener Namespace mit GET für Status und Aktivierung sowie geschützten POST-Routen für Verwaltung und Schreibaktionen. Die frühere GET-Beschreibung galt für den Ausgangsstand. |
| package/usr/lib/pve-zfs-replication-manager/dashboard.js | manager_patch.py | Wiederverwendung des nativen Node-Panel-/Store-/API2Request-/Locale-Musters und der extrahierten Display-Helfer; eigene Replikationsoberfläche. |

Neue Dateien/Ergänzungen: Copyright 2026 BuMaVory ZFS Replication Manager contributors, AGPL-3.0-only. Upstream-Dateiprüfsummen: docs/upstream-sources.json. Es werden keine bestehenden Snapshot-Schreib-/Rollback-Endpunkte oder Engine-Shellskripte übernommen.

Die unveränderte Upstream-Referenz wurde nur unter work/ untersucht. Das ZFSM-Repository wurde nicht geändert. Dies dokumentiert technische Herkunft, keine umfassende rechtliche Fremdcodeprüfung.

Erweiterung 0.2.0: `package/usr/lib/pve-zfs-replication-manager/vendor/guest_policy.py` ist eine byte-identische Kopie von `src/libexec/guest_policy.py` desselben ZFSM-Commits. `src/inventory.py` verwendet `storage_pools`, `live_guest_config`, `get_volid` sowie Disk-Key-Validatoren. Keine `can_delete`-/`can_rollback`-Ergebnisse werden von ZRM zur Autorisierung verwendet. `src/previous-dashboard-preview1.txt` ist der unveränderte eigene 0.1.0-GUI-Block, ausschließlich für einen exakt begrenzten Upgradepfad.

Erweiterung 0.3.0: Eigenes Managementmodul, PVE-POST-/Task-Anbindung und serverseitiges einmaliges Onboarding. `src/previous-dashboard-020.txt` ist der eigene unveränderte 0.2.0-GUI-Block für exakt begrenzte Upgrades. Engine-Payload: unverändertes `bashclub-zsync/usr/bin/bashclub-zsync` aus Bashclub-Commit `8a1ff3046d2eedeae46b8140ebabfdbf774d1756`; SHA256 in `src/engine_payload/manifest.json`, GPL-Lizenz und ursprüngliche Copyright-/MIT-Hinweise separat beigefügt. Keine Engine-Quelländerungen. Die eng begrenzte Manager-Snapshotanlage orchestriert ausschließlich den Replikationscheckpoint; Übertragungssemantik verbleibt in Bashclub.

0.3.1: `previous-dashboard-030.txt` ist der eigene unveränderte 0.3.0-Registrierungsblock für einen exakten Upgradepfad. Der unveränderte Engine-Payload bleibt derselbe.

0.3.2: Eigener 0.3.1-GUI-Block unverändert als `previous-dashboard-031.txt` für exakte Upgrades gespeichert; nur Kartenlayout verändert.

0.5.0: Eigene Module operations.py (GUID-/Scope-Prüfung und Folgelauforchestrierung), scheduler.py (eigene systemd-Units), monitoring.py (Zustandsnormalisierung/Details), scheduled_entry.py (native PVE-Taskanbindung). Unveränderter eigener 0.3.2-GUI-Block als previous-dashboard-032.txt für exakte Upgrades gespeichert. Bashclub-Payload und Commit unverändert; keine zweite Transferengine.

0.6.0: new local modules alarms.py / alarm_entry.py and own systemd observation units. Exact 0.5.1 rendered UI saved as previous-dashboard-051.txt for bounded upgrade recognition. No third-party engine changes.

0.7.0: own restore.py orchestrator and restore_native.pl use public PVE::LXC::Config/PVE::Storage interfaces. Native config reservation and strict parsing follow documented/source-inspected PVE patterns; no copied alternative replication engine. The restore transport uses PVE::Tools command arrays (each argument quoted by its pipeline helper), full single-snapshot zfs send and non-forced receive into a new VMID-reserved dataset. No receive -F, recursive send, imported properties or failure cleanup. Original pinned Bashclub replication payload unchanged. PVE source interfaces reviewed from upstream pve-container, pve-guest-common and pve-storage; exact installed PVE execution remains a live acceptance item. Exact 0.6.0 GUI block retained as previous-dashboard-060.txt.

0.8.0: own retention.py uses verified private run metadata and public ZFS snapshot GUID/hold/clone properties. Only non-recursive/non-forced exact snapshot destroy; no replication engine replacement. New own permanent replica pin holds, bounded batches, separate after-verified hook and uninstall pause. New nested Jobs/New job navigation and System & diagnostics. Exact 0.7.0 preview2 GUI preserved as previous-dashboard-070-preview2.txt. Operator-provided 19.11.2026 predecessor live report retained with provenance; no cloud live SSH validation or authenticated browser claim. Bashclub payload unchanged.

Preview 5 übernimmt das ZFSM-Prinzip begrenzter Terminbearbeitung ohne eine Folge nachgeholter Intervalle. Die ZFS-RM-Ausführung verwendet den bestehenden lokalen Dispatch-Lock und die Verwaltungssperre. Freigegebene alte Units werden beim Upgrade unverändert gelassen. [ZFSM-Richtlinienlauf und Zeitfenster](https://github.com/mbuse79/zfs-manager-pve/blob/0966537f4b76314a850b8d7f88bb4268603db902/src/zfsm_policies.py)

## Änderungen seit Preview 6
Die Integration prüft bekannte Vorgängerblöcke. Der Einrichtungsstatus erfordert Sys.Modify und die interaktive Administration als root@pam. Der Ereignisfilter, die Sperren und die Anzeige des Wiederherstellungsnachweises wurden erweitert. Der Paketbau sperrt die Installation dieses Kandidaten. Der gemeinsame Installer wird separat bereitgestellt. Die frühere Verweisliste ist als upstream-sources.json beigefügt. Frühere Testberichte und Installationsadressen sind nicht enthalten.
