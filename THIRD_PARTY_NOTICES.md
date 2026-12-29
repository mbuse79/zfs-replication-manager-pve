## RC3 · Leseschlüssel für historische Hinweise
Aktuelle Zuordnung in NOTICE-SUPPLEMENT.md. Angaben über ältere Lieferumfänge und Prüfungen sind historisch. install_driver.py gehört nicht zu diesem Paket.

# Third-party notices

This project contains code from BuMaVory ZFS Manager, https://github.com/mbuse79/zfs-manager-pve, copyright 2026 BuMaVory ZFS Manager contributors, AGPL-3.0-only. The license is included as LICENSE. Exact source and modifications are listed in PROVENANCE.md.

Proxmox VE, its Perl libraries and its ExtJS distribution are external runtime dependencies, not included in this package. Their original licenses and trademarks remain applicable. This is an independent community plugin, not an official Proxmox product.

The browser verification uses external ExtJS and Proxmox toolkit test assets. They are not redistributed in the source or Debian deliverables. Test screenshots use a simulated PVE shell and clearly labeled demonstration data.

## Optional isolated engine payload (0.3.0)

`package/usr/lib/pve-zfs-replication-manager/engine_payload/bashclub-zsync` is unmodified Bashclub Zsync code from commit `8a1ff3046d2eedeae46b8140ebabfdbf774d1756`, https://github.com/bashclub/zsync (development upstream https://code.bashclub.org/bashclub/zsync). Copyright 2024–2026 Thorsten Spille. GPL-3.0-or-later; earlier MIT-origin portions retain their notices. Full upstream LICENSE and DEP-5 copyright notices are included alongside this script. These engine files retain their own license; the project's AGPL designation does not replace it. The exact script source is shipped, not only a binary. Activation requires a separate user-confirmed action; package installation does not activate the engine.
