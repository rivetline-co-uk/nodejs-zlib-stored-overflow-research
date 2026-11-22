#!/bin/bash
# Sync the publication server from the working lab copy: proof-path rename + repo header.
set -e
SRC=/home/adrian/tasks/KAN-3278/nodejs-zlib-force-stored-20261119/lab/server34.js
DST=/home/adrian/tasks/KAN-3278/nodejs-zlib-stored-overflow-research/lab/vulnerable-server.js
python3 - "$SRC" "$DST" <<'PY'
import sys
src = open(sys.argv[1]).read()
src = src.replace('/tmp/kan3278-rce', '/tmp/dproof')
header = src.split('const http = require')[0]
neutral = """// vulnerable-server.js — lab target for the FORCE_STORED deflate pending-buffer overflow.
// An ordinary HTTP server that compresses request bodies with a zlib built via
// lab/build-zlib.sh (stock source + the upstream -DFORCE_STORED test hook). Run with
// LD_LIBRARY_PATH pointing at the built library; see README.md.
//
// Exploit chain in one POST /pwn:
//   walk:   uninitialized allocUnsafeSlow chunks -> libc base + predicted context address
//   read:   corrupt a sibling deflate_state -> flush echoes a chosen memory window back
//   write:  two ordered overflow blocks land a minimal 32-byte gadget (zfree=system,
//           opaque=cmd) over the victim stream's context
//   execute: V.destroy() -> Close -> deflateEnd -> TRY_FREE -> system(cmd)
"""
src = neutral + src[len(header):]
open(sys.argv[2], 'w').write(src)
print('synced')
PY
node --check "$DST"
