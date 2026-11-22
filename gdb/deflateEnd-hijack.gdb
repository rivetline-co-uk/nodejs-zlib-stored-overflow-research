# deflateEnd-hijack.gdb — observe the hijacked allocator callback at stream teardown.
# Run as the PARENT of the target (this host has ptrace_scope=1, so attach is blocked):
#   gdb -q -x gdb/deflateEnd-hijack.gdb --args /usr/bin/node lab/vulnerable-server.js
# then: python3 exploit.py http://127.0.0.1:19444
set pagination off
set breakpoint pending on
set environment LD_LIBRARY_PATH=lab/zlib-force/install/lib
set environment LAB_PORT=19444

# deflateEnd: report the stream's zfree/opaque when they look hijacked
break deflateEnd
commands
python
import gdb
try:
    strm = int(gdb.parse_and_eval('$rdi'))
    inf = gdb.selected_inferior()
    rq = lambda a: int.from_bytes(inf.read_memory(a, 8), 'little')
    zfree, opaque = rq(strm + 0x48), rq(strm + 0x50)
    state = rq(strm + 0x38)
    if 0x7f0000000000 <= state < 0x800000000000 and 0x500000000000 <= rq(state + 16) < 0x700000000000:
        gdb.write(f"ZFREE-HIJACK strm={strm:#x} zfree={zfree:#x} opaque={opaque:#x}\n")
        gdb.write("  zfree resolves to: " + str(gdb.execute('info symbol %d' % zfree, to_string=True)).strip() + "\n")
        try:
            cmd = bytes(inf.read_memory(opaque, 24)).split(b'\0')[0].decode('latin1')
            gdb.write(f"  opaque points at the command string: {cmd!r}\n")
        except Exception:
            pass
    gdb.execute('continue')
except Exception:
    gdb.execute('continue')
end
end

# system(): the decisive control-flow transfer
break system
commands
python
import gdb
gdb.execute('x/s $rdi')
gdb.execute('bt 4')
gdb.execute('continue')
end
end

run
