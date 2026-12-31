"""Module 6: minimal Unicorn harness.

Design rules:
  * never runs an entry point or DllMain unless you explicitly ask
  * every API is served by a Python handler; an unhandled one STOPS emulation
  * no syscalls, no network, no file I/O on the host
Two entry points:
  Emu.run_function(va, args, stop_va=None)   -> emulate one routine to its return
  Emu.run_until(va, stop_va, args)           -> run a stub until it reaches stop_va
"""
import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UcError
from unicorn.x86_const import *

ARGREGS = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)

class Stop(Exception): pass

def _overlap(a, asz, b, bsz): return a < b + bsz and b < a + asz

class Emu:
    STACK, STACK_SZ = 0x20000000, 0x400000
    HEAP, HEAP_SZ = 0x45000000, 0x4000000
    FAKE, FAKE_SZ = 0x60000000, 0x200000
    TEB, TEB_SZ = 0x50000000, 0x2000
    RET_MAGIC = 0xdeadbeefcafe0000
    SHIFT = 0x10000000           # stride a colliding region is bumped by (see _layout)

    def __init__(self, verbose=False, heap=None, avoid=None):
        """avoid=(base,size): the image you will map_image() later. The fixed regions
        (STACK/HEAP/FAKE/TEB/RET_MAGIC) are laid out at construction so none of them overlaps
        it; the whole layout is shifted by SHIFT until it fits. heap=VA overrides the heap base."""
        self._layout(avoid)
        if heap: self.HEAP = heap
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        m = self.mu
        m.mem_map(self.STACK, self.STACK_SZ); m.mem_map(self.HEAP, self.HEAP_SZ)
        m.mem_map(self.FAKE, self.FAKE_SZ); m.mem_write(self.FAKE, b'\xc3' * self.FAKE_SZ)
        m.mem_map(self.TEB, self.TEB_SZ); m.reg_write(UC_X86_REG_GS_BASE, self.TEB)
        m.mem_map(self.RET_MAGIC & ~0xfff, 0x1000); m.mem_write(self.RET_MAGIC, b'\xc3')
        self.heap_next = self.HEAP
        self.handlers = {}        # va -> callable(emu) ; callable must call emu.ret(value)
        self.names = {}           # va -> name (for logging)
        self.calls = []
        self.fake_next = self.FAKE
        self.verbose = verbose
        self.allocs = []
        m.hook_add(UC_HOOK_CODE, self._hook)
        m.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

    def regions(self):
        """Fixed regions as [(name, start, size)] for the current layout."""
        return [('STACK', self.STACK, self.STACK_SZ), ('HEAP', self.HEAP, self.HEAP_SZ),
                ('FAKE', self.FAKE, self.FAKE_SZ), ('TEB', self.TEB, self.TEB_SZ),
                ('RET_MAGIC', self.RET_MAGIC & ~0xfff, 0x1000)]

    def _layout(self, avoid):
        """Place each fixed region at its default unless it overlaps the image (avoid) or an already
        placed region; then bump only that region by SHIFT until it is free. Regions that do not
        collide keep their defaults, so fake pointers from an earlier Emu stay valid in a dump."""
        cls = type(self)
        taken = []
        if avoid: taken.append((avoid[0], ((avoid[1] + 0xfff) & ~0xfff) + 0x1000))   # same slack map_image() adds
        for name, size in (('STACK', cls.STACK_SZ), ('HEAP', cls.HEAP_SZ), ('FAKE', cls.FAKE_SZ), ('TEB', cls.TEB_SZ)):
            a = getattr(cls, name)
            for _ in range(64):
                if not any(_overlap(a, size, b, z) for b, z in taken): break
                a += self.SHIFT
            else: raise ValueError('cannot place %s around image %#x+%#x' % (name, avoid[0], avoid[1]))
            setattr(self, name, a); taken.append((a, size))
        self.RET_MAGIC = cls.RET_MAGIC
        while any(_overlap(self.RET_MAGIC & ~0xfff, 0x1000, b, z) for b, z in taken): self.RET_MAGIC += 0x10000

    # --- memory helpers ----------------------------------------------------
    def map_image(self, img_bytes, base):
        """Map an image at VA base. Raises ValueError if it overlaps a fixed region
        (construct with avoid=(base,size) to lay the regions out around it)."""
        size = ((len(img_bytes) + 0xfff) & ~0xfff) + 0x1000
        for n, s, z in self.regions():
            if _overlap(base, size, s, z):
                raise ValueError('image %#x+%#x overlaps %s at %#x; pass avoid=(base,size) to Emu()' % (base, size, n, s))
        self.mu.mem_map(base, size)
        self.mu.mem_write(base, bytes(img_bytes))
    def rd64(self, a): return struct.unpack('<Q', self.mu.mem_read(a, 8))[0]
    def wr64(self, a, v): self.mu.mem_write(a, struct.pack('<Q', v))
    def rd(self, a, n): return bytes(self.mu.mem_read(a, n))
    def wr(self, a, b): self.mu.mem_write(a, b)
    def cstr(self, a, n=512): return self.rd(a, n).split(b'\0')[0].decode(errors='replace')
    def wstr(self, a, n=1024): return self.rd(a, n).decode('utf-16le', errors='replace').split('\0')[0]
    def alloc(self, size, zero=True):
        size = (size + 0xfff) & ~0xfff
        a = self.heap_next; self.heap_next += size + 0x1000
        if zero: self.mu.mem_write(a, b'\0' * size)
        self.allocs.append((a, size)); return a
    def fake_ptr(self, name):
        a = self.fake_next; self.fake_next += 0x10; self.names[a] = name
        return a
    def arg(self, n):
        if n < 4: return self.mu.reg_read(ARGREGS[n])
        return self.rd64(self.mu.reg_read(UC_X86_REG_RSP) + 8 + n * 8)
    def ret(self, val=0):
        rsp = self.mu.reg_read(UC_X86_REG_RSP); r = self.rd64(rsp)
        self.mu.reg_write(UC_X86_REG_RSP, rsp + 8); self.mu.reg_write(UC_X86_REG_RAX, val & 0xffffffffffffffff)
        self.mu.reg_write(UC_X86_REG_RIP, r)

    # --- API handlers --------------------------------------------------------
    def on(self, va, name, fn=None):
        """Register handler. fn(emu) must end with emu.ret(x). Default: return 0."""
        self.handlers[va] = fn or (lambda e: e.ret(0)); self.names[va] = name
    def on_many(self, mapping):
        """mapping: {va: name}. Uses built-in handlers by name when available."""
        for va, name in mapping.items():
            short = name.split('!')[-1]
            self.on(va, name, BUILTIN.get(short))

    # --- hooks ---------------------------------------------------------------
    def _hook(self, mu, addr, size, ud):
        if addr in self.handlers:
            self.calls.append(self.names[addr])
            if self.verbose: print("  call", self.names[addr])
            self.handlers[addr](self)
        elif addr == self.stop_va:
            mu.emu_stop()
        elif self.FAKE <= addr < self.FAKE + self.FAKE_SZ:
            n = self.names.get(addr, 'fake@%x' % addr)
            self.unhandled = n; print("UNHANDLED API", n, "-> stop"); mu.emu_stop()
    def _unmapped(self, mu, access, addr, size, value, ud):
        self.fault = (addr, mu.reg_read(UC_X86_REG_RIP))
        if self.verbose: print("unmapped %x at rip %x" % self.fault)
        return False

    # --- run -----------------------------------------------------------------
    def _prep(self, args):
        rsp = self.STACK + self.STACK_SZ // 2
        self.mu.reg_write(UC_X86_REG_RSP, rsp); self.mu.reg_write(UC_X86_REG_RBP, rsp)
        self.wr64(rsp, self.RET_MAGIC)
        for i, a in enumerate(args[:4]): self.mu.reg_write(ARGREGS[i], a)
        for i, a in enumerate(args[4:]): self.wr64(rsp + 8 + (i + 4) * 8, a)
        self.unhandled = None; self.fault = None
    def run_function(self, va, args=(), count=100_000_000, stop_va=None, timeout=0):
        """Emulate the routine at VA va with Win64 args until it returns (or reaches stop_va).
        count = max instructions, timeout = microseconds of wall clock (0 = none). Returns rax."""
        self.stop_va = stop_va or self.RET_MAGIC
        self._prep(args)
        try: self.mu.emu_start(va, self.RET_MAGIC, timeout=timeout, count=count)
        except UcError as e: self.error = e
        return self.mu.reg_read(UC_X86_REG_RAX)
    def run_until(self, va, stop_va, args=(), count=200_000_000, timeout=0):
        return self.run_function(va, args, count, stop_va, timeout)
    def reg(self, r): return self.mu.reg_read(r)

# ---- built-in handlers keyed by API short name -------------------------------
def _heapalloc(e): e.ret(e.alloc(e.arg(2)))
def _malloc(e): e.ret(e.alloc(e.arg(0)))
def _memcpy(e): d, s, n = e.arg(0), e.arg(1), e.arg(2); e.wr(d, e.rd(s, n)); e.ret(d)
def _memset(e): d, c, n = e.arg(0), e.arg(1), e.arg(2); e.wr(d, bytes([c & 0xff]) * n); e.ret(d)
def _memcmp(e):
    a, b = e.rd(e.arg(0), e.arg(2)), e.rd(e.arg(1), e.arg(2)); e.ret(0 if a == b else (1 if a > b else 0xffffffff))
def _strlen(e): e.ret(len(e.cstr(e.arg(0), 4096)))
def _virtualalloc(e): e.ret(e.alloc(e.arg(1)))
def _ntalloc(e):      # NtAllocateVirtualMemory(h, *base, zero, *size, type, prot)
    pb, ps = e.arg(1), e.arg(3); sz = e.rd64(ps); a = e.alloc(sz); e.wr64(pb, a); e.wr64(ps, (sz + 0xfff) & ~0xfff); e.ret(0)
def _loadlib(e): e.ret(e.fake_ptr('hmod:' + e.cstr(e.arg(0))))
def _getproc(e):
    n = e.cstr(e.arg(1)) if e.arg(1) > 0x10000 else 'ord%d' % e.arg(1); e.ret(e.fake_ptr(n))
def _ret1(e): e.ret(1)
def _ret0(e): e.ret(0)
def _stop(e): e.mu.emu_stop()
BUILTIN = {
    'HeapAlloc': _heapalloc, 'RtlAllocateHeap': _heapalloc, 'malloc': _malloc, 'LocalAlloc': lambda e: e.ret(e.alloc(e.arg(1))),
    'GlobalAlloc': lambda e: e.ret(e.alloc(e.arg(1))), 'HeapFree': _ret1, 'RtlFreeHeap': _ret1, 'free': _ret0,
    'GetProcessHeap': lambda e: e.ret(e.HEAP), 'memcpy': _memcpy, 'memmove': _memcpy, 'RtlMoveMemory': _memcpy,
    'memset': _memset, 'RtlFillMemory': _memset, 'memcmp': _memcmp, 'strlen': _strlen,
    'VirtualAlloc': _virtualalloc, 'VirtualProtect': _ret1, 'VirtualFree': _ret1,
    'NtAllocateVirtualMemory': _ntalloc, 'ZwAllocateVirtualMemory': _ntalloc,
    'NtProtectVirtualMemory': _ret0, 'ZwProtectVirtualMemory': _ret0, 'NtFreeVirtualMemory': _ret0, 'ZwFreeVirtualMemory': _ret0,
    'LoadLibraryA': _loadlib, 'LoadLibraryW': lambda e: e.ret(e.fake_ptr('hmod:' + e.wstr(e.arg(0)))),
    'GetProcAddress': _getproc, 'GetLastError': _ret0, 'SetLastError': _ret0,
    'ExitProcess': _stop, 'ExitThread': _stop, 'RtlExitUserThread': _stop, 'TerminateProcess': _stop,
}
