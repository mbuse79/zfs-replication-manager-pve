# Adapted from mbuse79/zfs-manager-pve, AGPL-3.0-only. See PROVENANCE.md.
import os
from pathlib import Path
import stat
import tempfile
NODE_CLASS = "Ext.define('PVE.node.Config', {"
ANCHOR = "        if (caps.nodes['Sys.Audit']) {\n            me.items.push(\n                {\n                    xtype: 'proxmoxNodeServiceView',"

def source_scope(text):
    start = text.find(NODE_CLASS)
    if start == -1 or text.count(NODE_CLASS) != 1:
        raise RuntimeError('PVE.node.Config nicht eindeutig gefunden')
    stop = text.find('\nExt.define(', start + len(NODE_CLASS))
    if stop == -1:
        raise RuntimeError('Ende von PVE.node.Config nicht gefunden')
    return start, stop

def write_atomic(path, data):
    old = path.stat()
    fd, tempname = tempfile.mkstemp(prefix='.pve-zfs-navtest-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tempname, stat.S_IMODE(old.st_mode))
        os.chown(tempname, old.st_uid, old.st_gid)
        os.replace(tempname, path)
    finally:
        if os.path.exists(tempname):
            os.unlink(tempname)
