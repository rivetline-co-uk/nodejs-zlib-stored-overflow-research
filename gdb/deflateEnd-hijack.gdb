# deflateEnd-hijack.gdb — catch the hijacked allocator callback firing system(cmd).
# pwndbg-safe: a single Python Breakpoint, one stop total (minimal ptrace distortion).
# Run as the PARENT of the target from the repository root (ptrace_scope=1 blocks attach):
#   pwndbg -q -x gdb/deflateEnd-hijack.gdb --args /usr/bin/nodejs lab/vulnerable-server.js
# then: python3 exploit.py http://127.0.0.1:19444
set pagination off
set breakpoint pending on
set environment LD_LIBRARY_PATH=lab/zlib-force/install/lib
set environment LAB_PORT=19444
# A missed groom crashes the inferior; let fatal signals kill it so the session
# ends (and the capture completes) instead of waiting at a signal stop.
handle SIGSEGV nostop noprint pass
handle SIGABRT nostop noprint pass

python
import gdb

class SysBP(gdb.Breakpoint):
    """system(): reached only via the hijacked zfree at stream teardown."""
    def __init__(self):
        super().__init__('system')
    def stop(self):
        gdb.write("\n=== system() reached via the hijacked zfree ===\n")
        gdb.execute('x/s $rdi')          # the command string
        gdb.execute('bt 4')              # deflateEnd / _ZdlPv path in the call stack
        gdb.execute('kill')
        import os
        os._exit(0)

def on_objfile(ev):
    name = ev.new_objfile.filename or ''
    if 'libc' in name and 'ld-linux' not in name:
        try:
            SysBP()
        except Exception:
            pass
        gdb.events.new_objfile.disconnect(on_objfile)

gdb.events.new_objfile.connect(on_objfile)
end

run
quit
