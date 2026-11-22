# Exploiting a zlib pending-buffer overflow in Node.js without cheating the heap

It demonstrates target-side code execution invoked through an HTTP lab endpoint for a deliberately
introduced deflate pending-buffer overflow — stock zlib 1.4 built with the upstream
`FORCE_STORED` compile-time test hook, which has shipped in zlib's `trees.c` for decades —
under fully default process settings (default libuv thread pool, no `--expose-gc`), with every
address derived from an in-band leak oracle.

The current server-side `POST /pwn` handler contains the grooming, corruption and trigger logic;
`exploit.py` only invokes that handler and verifies the returned proof. This is therefore an
exploit-engineering harness that proves primitive-to-control-flow conversion, not yet an
attacker-only production-style remote exploit.

**This is not a stock zlib or Node.js vulnerability.** The overflow exists only because the
library is built with `FORCE_STORED` (deflate always emits stored blocks), and only when the
deflate pending buffer is smaller than the 32 KB window-limited maximum stored block
(`memLevel <= 6`; the default `memLevel 8` uses a 64 KB pending buffer and is not
reachable). Treat this as an exploit-engineering study, not an advisory.

## Layout

- `lab/build-zlib.sh` — fetch stock zlib 1.4, build it with `-DFORCE_STORED` (no patch).
- `lab/vulnerable-server.js` — loopback-only HTTP target; `POST /pwn` runs the full chain.
- `exploit.py` — the external trigger and proof-verification client: `python3 exploit.py http://127.0.0.1:19444`.
- `gdb/deflateEnd-hijack.gdb` — observes the hijacked `zfree(opaque)` call at teardown.
- `media/` — evidence captures referenced by the article.

## Reproduction

Tested on Ubuntu 26.04 (kernel 6.17), Node.js 26 (system `/usr/bin/nodejs`), zlib 1.4,
glibc 2.43. Everything is loopback-only; the target never listens on a non-local address.

```console
$ lab/build-zlib.sh                 # builds lab/zlib-force/install/lib/libz.so.1
$ LD_LIBRARY_PATH=lab/zlib-force/install/lib LAB_PORT=19444 \
      node lab/vulnerable-server.js &
$ python3 exploit.py http://127.0.0.1:19444
attempt 1: no success this pass (walk); retrying in-process
attempt 2: target-side code execution confirmed
victim id output, returned in the HTTP response:
uid=1000(adrian) gid=1000(adrian) groups=...
```

`exploit.py` uses only the HTTP interface, but only as a trigger and proof verifier: it invokes
the server-side lab handler and parses the response; it does not deliver the grooming, corruption
or control-flow stages. The chain is heap-grooming based and intentionally uses no determinism
knobs, so an individual attempt can miss; the client retries in-process, and a fresh target process
succeeds roughly half to two-thirds of the time in our measurements. If the target process
dies (a missed groom corrupts the wrong neighbour), restart it and run again.

### Two values are machine-specific

`lab/vulnerable-server.js` carries two calibration constants for this exact glibc build:
`BIN_OFF` (offset of the leaked allocator-bookkeeping pointer from the libc ELF base) and
`SYSTEM_OFF` (offset of `system` within libc). On a different glibc, re-derive them: leak
once under the debugger, compute `leaked_anchor - libc_base` and
`system - libc_base`. Everything else in the chain is layout-derived at runtime.

## How the chain works (summary)

1. **Leak.** `Buffer.allocUnsafeSlow` returns uninitialized heap memory. After grooming
   (short-lived deflate streams freed via `destroy()`, then allocation pressure that drives
   V8 through a major GC), a recycled chunk carries a pointer into libc's allocator
   bookkeeping (which anchors the libc base — ASLR defeated) and a heap pointer predicting
   where the victim stream's context object lands.
2. **Read.** A first overflow rewrites a neighbouring `deflate_state` so that a flush
   echoes a chosen 688-byte memory window back in the HTTP response — yielding the victim
   stream's internal state address. No static address is ever used (PIE is moot).
3. **Write.** A second overflow, split into two ordered blocks to fit the per-block symbol
   budget, plants a minimal 32-byte gadget: the stream's `zfree` becomes `system`, its
   `opaque` becomes a pointer to the command string. Nothing is written to the stack or the
   GOT (canary and RELRO are not engaged); no injected or reused code bytes run on the stack
   or heap (NX is moot) — the only transfer is one call through a legitimately dispatched
   function pointer.
4. **Execute.** `V.destroy()` runs zlib's teardown, which calls `zfree(opaque)` — now
   `system(command)`. The command's output is written to a file and returned in the HTTP
   response as proof.

The two determinism knobs a naive version of this exploit would use are deliberately
absent: the default four-thread libuv pool is kept (three long-running compression pumps
monopolise three threads so the exploit streams serialise onto one allocator arena), and
`--expose-gc` is replaced by allocation-pressure garbage collection. See the article for
the full discussion and the measured reliability cost.
