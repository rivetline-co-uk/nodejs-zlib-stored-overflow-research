# deflateEnd-hijack.gdb — observe the hijacked allocator callback at stream teardown.
# pwndbg-safe: Python Breakpoint classes (no commands/continue deadlock).
# Run as the PARENT of the target from the repository root (ptrace_scope=1 blocks attach):
#   pwndbg -q -x gdb/deflateEnd-hijack.gdb --args /usr/bin/nodejs lab/vulnerable-server.js
# then: python3 exploit.py http://127.0.0.1:19444
set pagination off
set breakpoint pending on
set environment LD_LIBRARY_PATH=lab/zlib-force/install/lib
set environment LAB_PORT=19444

python
import gdb

def rq(inf, a):
    return int.from_bytes(inf.read_memory(a, 8), 'little')

class ZfreeBP(gdb.Breakpoint):
    """deflateEnd: report when a stream's zfree has been hijacked to system."""
    def __init__(self):
        super().__init__('deflateEnd')
    def stop(self):
        try:
            inf = gdb.selected_inferior()
            strm = int(gdb.parse_and_eval('$rdi'))
            zfree, opaque = rq(inf, strm + 0x48), rq(inf, strm + 0x50)
            sym = gdb.execute('info symbol %d' % zfree, to_string=True).strip()
            if 'system' in sym:
                gdb.write("\n=== deflateEnd on the groomed stream ===\n")
                gdb.write(f"  strm={strm:#x}  zfree={zfree:#x}  -> {sym}\n")
                try:
                    cmd = bytes(inf.read_memory(opaque, 24)).split(b'\0')[0].decode('latin1')
                    gdb.write(f"  opaque={opaque:#x} -> command string {cmd!r}\n")
                except Exception:
                    pass
        except Exception:
            pass
        return False            # continue

class SysBP(gdb.Breakpoint):
    """system(): the decisive control-flow transfer; print and end the session."""
    def __init__(self):
        super().__init__('system')
    def stop(self):
        gdb.write("\n=== system() reached via the hijacked zfree ===\n")
        gdb.execute('x/s $rdi')
        gdb.execute('bt 4')
        gdb.execute('kill')
        import os
        os._exit(0)             # terminate debugger + inferior deterministically

def on_objfile(ev):
    name = ev.new_objfile.filename or ''
    if 'libc' in name and 'ld-linux' not in name:
        try:
            SysBP()
        except Exception:
            pass
        gdb.events.new_objfile.disconnect(on_objfile)

gdb.events.new_objfile.connect(on_objfile)
ZfreeBP()
end

run
