"""Module 6: minimal Unicorn harness.

Design rules:
  * never runs an entry point or DllMain unless you explicitly ask
  * every API is served by a Python handler; an unhandled one STOPS emulation
  * no syscalls, no network, no file I/O on the host
Two entry points:
  Emu.run_function(va, args, stop_va=None)   -> emulate one routine to its return
  Emu.run_until(va, stop_va, args)           -> run a stub until it reaches stop_va
Modes:
  mode='x64'  Win64 ABI: rcx/rdx/r8/r9 then stack, 8-byte pointers, GS -> TEB
  mode='x86'  stdcall/cdecl: every arg on the stack ([esp+4+4n] at entry), 4-byte pointers, FS -> TEB
"""
import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UcError
from unicorn.x86_const import *

ARGREGS = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)

# x86 stdcall APIs pop their own arguments; a Python handler that returns through Emu.ret() must do
# the same or the caller's stack drifts. Count of 4-byte args per WinAPI name (CRT cdecl names = 0).
STDCALL_ARGS = {
    'HeapAlloc': 3, 'RtlAllocateHeap': 3, 'HeapFree': 3, 'RtlFreeHeap': 3, 'GetProcessHeap': 0,
    'LocalAlloc': 2, 'GlobalAlloc': 2, 'VirtualAlloc': 4, 'VirtualProtect': 4, 'VirtualFree': 3,
    'RtlMoveMemory': 3, 'RtlFillMemory': 3,
    'NtAllocateVirtualMemory': 6, 'ZwAllocateVirtualMemory': 6, 'NtProtectVirtualMemory': 5, 'ZwProtectVirtualMemory': 5,
    'NtFreeVirtualMemory': 4, 'ZwFreeVirtualMemory': 4,
    'LoadLibraryA': 1, 'LoadLibraryW': 1, 'GetProcAddress': 2, 'GetLastError': 0, 'SetLastError': 1,
    'ExitProcess': 1, 'ExitThread': 1, 'RtlExitUserThread': 1, 'TerminateProcess': 2,
}

class Stop(Exception): pass

def _overlap(a, asz, b, bsz): return a < b + bsz and b < a + asz

class Emu:
    STACK, STACK_SZ = 0x20000000, 0x400000
    HEAP, HEAP_SZ = 0x45000000, 0x4000000
    FAKE, FAKE_SZ = 0x60000000, 0x200000
    TEB, TEB_SZ = 0x50000000, 0x2000
    RET_MAGIC = 0xdeadbeefcafe0000
    RET_MAGIC32 = 0x0dead000      # x86: must fit 32 bits and miss every default region above
    SHIFT = 0x10000000           # stride a colliding region is bumped by (see _layout)

    def __init__(self, verbose=False, heap=None, avoid=None, mode='x64'):
        """avoid=(base,size): the image you will map_image() later. The fixed regions
        (STACK/HEAP/FAKE/TEB/RET_MAGIC) are laid out at construction so none of them overlaps
        it; a colliding region is shifted by SHIFT until it fits. heap=VA overrides the heap base.
        mode='x64' (default) or 'x86' selects the calling convention and pointer width."""
        if mode not in ('x64', 'x86'): raise ValueError('mode must be x64 or x86')
        self.mode, self.is64 = mode, mode == 'x64'
        self.ptr = 8 if self.is64 else 4
        self._ptr_fmt = '<Q' if self.is64 else '<I'
        if self.is64: self.R_SP, self.R_BP, self.R_IP, self.R_AX = UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RAX
        else:         self.R_SP, self.R_BP, self.R_IP, self.R_AX = UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EIP, UC_X86_REG_EAX
        self._layout(avoid)
        if heap: self.HEAP = heap
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64 if self.is64 else UC_MODE_32)
        m = self.mu
        m.mem_map(self.STACK, self.STACK_SZ); m.mem_map(self.HEAP, self.HEAP_SZ)
        m.mem_map(self.FAKE, self.FAKE_SZ); m.mem_write(self.FAKE, b'\xc3' * self.FAKE_SZ)
        m.mem_map(self.TEB, self.TEB_SZ)
        if self.is64: m.reg_write(UC_X86_REG_GS_BASE, self.TEB)
        else: self._setup_fs_x86()
        m.mem_map(self.RET_MAGIC & ~0xfff, 0x1000); m.mem_write(self.RET_MAGIC, b'\xc3')
        self.heap_next = self.HEAP
        self.handlers = {}        # va -> callable(emu) ; callable must call emu.ret(value)
        self.names = {}           # va -> name (for logging)
        self.pops = {}            # va -> stdcall bytes to pop on ret (x86 only)
        self._cur_pop = 0
        self.calls = []
        self.fake_next = self.FAKE
        self.verbose = verbose
        self.allocs = []
        m.hook_add(UC_HOOK_CODE, self._hook)
        m.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

    def _setup_fs_x86(self):
        """32-bit mode: FS_BASE cannot be written directly, so install a tiny GDT (last 0x100 bytes of
        the TEB page): null, flat data, flat code, FS data with base = TEB. Every segment register is
        reloaded from it (once a GDT exists the stale null selectors in CS/DS/ES/SS fault at 0)."""
        gdt = self.TEB + self.TEB_SZ - 0x100                      # 0x100 bytes at the end of the TEB page
        def desc(base, limit=0xfffff, flags=0xc, access=0x93):   # 4K-granular, 32-bit, present, data r/w
            return struct.pack('<HHBBBB', limit & 0xffff, base & 0xffff, (base >> 16) & 0xff, access,
                               ((limit >> 16) & 0xf) | (flags << 4), (base >> 24) & 0xff)
        table = desc(0, 0, 0, 0) + desc(0) + desc(0, access=0x9b) + desc(self.TEB)   # null, flat data, flat code, FS
        self.mu.mem_write(gdt, table)
        self.mu.reg_write(UC_X86_REG_GDTR, (0, gdt, len(table) - 1, 0))
        for r, sel in ((UC_X86_REG_CS, 2 << 3), (UC_X86_REG_DS, 1 << 3), (UC_X86_REG_ES, 1 << 3),
                       (UC_X86_REG_SS, 1 << 3), (UC_X86_REG_FS, 3 << 3)):
            self.mu.reg_write(r, sel)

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
        self.RET_MAGIC = cls.RET_MAGIC if self.is64 else cls.RET_MAGIC32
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
    def rd32(self, a): return struct.unpack('<I', self.mu.mem_read(a, 4))[0]
    def wr32(self, a, v): self.mu.mem_write(a, struct.pack('<I', v & 0xffffffff))
    def rdptr(self, a):
        """Read one pointer (8 bytes on x64, 4 on x86) at VA a."""
        return struct.unpack(self._ptr_fmt, self.mu.mem_read(a, self.ptr))[0]
    def wrptr(self, a, v):
        """Write one pointer-width value at VA a."""
        self.mu.mem_write(a, struct.pack(self._ptr_fmt, v & ((1 << (8 * self.ptr)) - 1)))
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

    # --- calling convention (the only mode-specific code besides __init__) ---
    def arg(self, n):
        """Argument n of the function being handled, at its entry (return address still on the stack).
        x64: rcx,rdx,r8,r9 then [rsp+8+8n]; x86: [esp+4+4n]."""
        if self.is64:
            if n < 4: return self.mu.reg_read(ARGREGS[n])
            return self.rd64(self.mu.reg_read(UC_X86_REG_RSP) + 8 + n * 8)
        return self.rd32(self.mu.reg_read(UC_X86_REG_ESP) + 4 + n * 4)
    def ret(self, val=0, pop=None):
        """Return from a handler: pop the return address, set rax/eax, jump back.
        x86: a stdcall callee also pops its arguments, so `pop` bytes are discarded as well.
        pop=None uses the count registered for the handler (STDCALL_ARGS by name, via on()/on_many());
        cdecl callees (memcpy, malloc...) pop nothing. x64 ignores pop."""
        sp = self.mu.reg_read(self.R_SP); r = self.rdptr(sp)
        extra = 0 if self.is64 else (self._cur_pop if pop is None else pop)
        self.mu.reg_write(self.R_SP, sp + self.ptr + extra)
        self.mu.reg_write(self.R_AX, val & ((1 << (8 * self.ptr)) - 1))
        self.mu.reg_write(self.R_IP, r)
    def _prep(self, args):
        """Fresh stack with RET_MAGIC as return address; x64 args in regs then [rsp+8+8n],
        x86 args pushed right-to-left so arg n sits at [esp+4+4n]."""
        sp = self.STACK + self.STACK_SZ // 2
        self.mu.reg_write(self.R_SP, sp); self.mu.reg_write(self.R_BP, sp)
        self.wrptr(sp, self.RET_MAGIC)
        if self.is64:
            for i, a in enumerate(args[:4]): self.mu.reg_write(ARGREGS[i], a)
            for i, a in enumerate(args[4:]): self.wr64(sp + 8 + (i + 4) * 8, a)
        else:
            for i, a in enumerate(args): self.wr32(sp + 4 + i * 4, a)
        self.unhandled = None; self.fault = None; self.error = None

    def stop_reason(self) -> str | None:
        """Why the last run ended early, or None if no unhandled API, memory fault or CPU error was
        seen. Callers must check this before trusting the emulated output."""
        if self.unhandled: return 'unhandled API %s' % self.unhandled
        if self.fault: return 'unmapped %#x at ip %#x' % self.fault
        if self.error: return 'cpu error: %s' % self.error
        return None

    # --- API handlers --------------------------------------------------------
    def on(self, va, name, fn=None, pop=None):
        """Register handler. fn(emu) must end with emu.ret(x). Without fn only the name is recorded and
        calling the API STOPS emulation (self.unhandled = name); to stub an API pass an explicit
        handler such as lambda e: e.ret(0).
        pop: x86 stdcall bytes to drop on return; defaults to 4*STDCALL_ARGS[short name] (0 if unknown)."""
        self.names[va] = name
        if fn: self.handlers[va] = fn
        else: self.handlers.pop(va, None)
        if not self.is64:
            self.pops[va] = pop if pop is not None else 4 * STDCALL_ARGS.get(name.split('!')[-1], 0)
    def on_many(self, mapping):
        """mapping: {va: name}. Uses built-in handlers by name; a name without one stops emulation when called."""
        for va, name in mapping.items():
            short = name.split('!')[-1]
            self.on(va, name, BUILTIN.get(short))

    # --- hooks ---------------------------------------------------------------
    def _hook(self, mu, addr, size, ud):
        if addr in self.handlers:
            self.calls.append(self.names[addr])
            if self.verbose: print("  call", self.names[addr])
            self._cur_pop = self.pops.get(addr, 0)
            self.handlers[addr](self)
        elif addr == self.stop_va:
            mu.emu_stop()
        elif addr in self.names or self.FAKE <= addr < self.FAKE + self.FAKE_SZ:
            n = self.names.get(addr, 'fake@%x' % addr)
            self.unhandled = n; print("UNHANDLED API", n, "-> stop"); mu.emu_stop()
    def _unmapped(self, mu, access, addr, size, value, ud):
        self.fault = (addr, mu.reg_read(self.R_IP))
        if self.verbose: print("unmapped %x at rip %x" % self.fault)
        return False

    # --- run -----------------------------------------------------------------
    def run_function(self, va, args=(), count=100_000_000, stop_va=None, timeout=0):
        """Emulate the routine at VA va with args (Win64 regs/stack or x86 stack, per mode) until it
        returns (or reaches stop_va). count = max instructions, timeout = microseconds of wall clock
        (0 = none). Returns rax (eax on x86)."""
        self.stop_va = stop_va or self.RET_MAGIC
        self._prep(args)
        try: self.mu.emu_start(va, self.RET_MAGIC, timeout=timeout, count=count)
        except UcError as e: self.error = e
        return self.mu.reg_read(self.R_AX)
    def run_until(self, va, stop_va, args=(), count=200_000_000, timeout=0):
        return self.run_function(va, args, count, stop_va, timeout)
    def reg(self, r): return self.mu.reg_read(r)

# ---- built-in handlers keyed by API short name -------------------------------
# All of them read arguments through e.arg(n) and pointers through e.rdptr/e.wrptr, so they
# work unchanged in both modes.
def _heapalloc(e): e.ret(e.alloc(e.arg(2)))
def _malloc(e): e.ret(e.alloc(e.arg(0)))
def _memcpy(e): d, s, n = e.arg(0), e.arg(1), e.arg(2); e.wr(d, e.rd(s, n)); e.ret(d)
def _memset(e): d, c, n = e.arg(0), e.arg(1), e.arg(2); e.wr(d, bytes([c & 0xff]) * n); e.ret(d)
def _memcmp(e):
    a, b = e.rd(e.arg(0), e.arg(2)), e.rd(e.arg(1), e.arg(2)); e.ret(0 if a == b else (1 if a > b else 0xffffffff))
def _strlen(e): e.ret(len(e.cstr(e.arg(0), 4096)))
def _virtualalloc(e): e.ret(e.alloc(e.arg(1)))
def _ntalloc(e):      # NtAllocateVirtualMemory(h, *base, zero, *size, type, prot)
    pb, ps = e.arg(1), e.arg(3); sz = e.rdptr(ps); a = e.alloc(sz); e.wrptr(pb, a); e.wrptr(ps, (sz + 0xfff) & ~0xfff); e.ret(0)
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
