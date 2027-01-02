        var safeZFSValue = function (value) {
            return Ext.String.htmlEncode(String(value === null || value === undefined ? '' : value));
        };
        var zfsBytes = function (value) {
            var n = Number(value);
            if (!isFinite(n) || n < 0) {
                return '—';
            }
            var u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
            var k = 0;
            while (n >= 1024 && k < u.length - 1) {
                n /= 1024;
                k++;
            }
            return n.toFixed(k ? 1 : 0) + ' ' + u[k];
        };
