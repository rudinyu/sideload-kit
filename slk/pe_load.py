"""Module 0: PE loading helpers shared by every other module.

Accepts normal PE files *and* memory-dumped (already mapped) images:
    PEImage(path)                      # file on disk
    PEImage(path, mapped=True, base=X) # dump where raw == virtual
"""
import struct, hashlib, datetime
import pefile

class PEImage:
    def __init__(self, path=None, data=None, mapped=False, base=None):
        self.path = path; self.mapped = mapped
        raw = data if data is not None else open(path, 'rb').read()
        self.raw = bytes(raw)
        if mapped:
            raw = bytearray(raw)
            if raw[:2] != b'MZ': raw[0:2] = b'MZ'
            lf = struct.unpack_from('<I', raw, 0x3c)[0]
            if raw[lf:lf+4] != b'PE\0\0': raw[lf:lf+4] = b'PE\0\0'
            pe = pefile.PE(data=bytes(raw), fast_load=True)
            for s in pe.sections:
                s.PointerToRawData = s.VirtualAddress
                s.SizeOfRawData = s.Misc_VirtualSize
            if base is not None:
                pe.OPTIONAL_HEADER.ImageBase = base
            self.pe = pefile.PE(data=pe.write())
        else:
            self.pe = pefile.PE(data=self.raw)
        self.img = self.pe.get_memory_mapped_image()
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.is64 = self.pe.FILE_HEADER.Machine == 0x8664

    # --- basics -----------------------------------------------------------
    def sha256(self): return hashlib.sha256(self.raw).hexdigest()
    def md5(self): return hashlib.md5(self.raw).hexdigest()
    def imphash(self):
        try: return self.pe.get_imphash()
        except Exception: return None
    def compile_time(self):
        return datetime.datetime.fromtimestamp(self.pe.FILE_HEADER.TimeDateStamp, datetime.UTC)
    def section(self, name):
        name = name.encode() if isinstance(name, str) else name
        for s in self.pe.sections:
            if s.Name.startswith(name): return s
        return None
    def sections(self):
        return [dict(name=s.Name.decode(errors='replace').strip('\0'), va=s.VirtualAddress,
                     vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsize=s.SizeOfRawData,
                     entropy=round(s.get_entropy(), 2), chars=s.Characteristics) for s in self.pe.sections]
    def rva2off(self, rva): return self.pe.get_offset_from_rva(rva)
    def off2rva(self, off): return self.pe.get_rva_from_offset(off)
    def va(self, rva): return self.base + rva
    def rva(self, va): return va - self.base
    def read(self, rva, n): return bytes(self.img[rva:rva+n])

    # --- imports / exports -------------------------------------------------
    def imports(self):
        out = []
        for imp in getattr(self.pe, 'DIRECTORY_ENTRY_IMPORT', []):
            for i in imp.imports:
                out.append(dict(dll=imp.dll.decode(errors='replace'),
                                name=i.name.decode() if i.name else None,
                                ordinal=i.ordinal, iat=i.address))
        return out
    def iat_map(self):
        """IAT slot VA -> 'DLL!name'"""
        return {i['iat']: f"{i['dll']}!{i['name'] or 'ord%d' % i['ordinal']}" for i in self.imports()}
    def iat_values(self):
        """IAT slot *value* (as found in a memory dump) -> 'DLL!name'"""
        m = {}
        for i in self.imports():
            off = i['iat'] - self.base
            if 0 <= off < len(self.img) - 8:
                v = struct.unpack_from('<Q' if self.is64 else '<I', self.img, off)[0]
                m[v] = f"{i['dll']}!{i['name'] or 'ord%d' % i['ordinal']}"
        return m
    def exports(self):
        e = getattr(self.pe, 'DIRECTORY_ENTRY_EXPORT', None)
        if not e: return None
        mod = self.pe.get_string_at_rva(e.struct.Name)
        syms = [dict(ordinal=s.ordinal, rva=s.address, name=s.name.decode() if s.name else None,
                     section=(self.pe.get_section_by_rva(s.address).Name.decode(errors='replace').strip('\0')
                              if self.pe.get_section_by_rva(s.address) else None))
                for s in sorted(e.symbols, key=lambda x: x.ordinal)]
        return dict(module=mod.decode(errors='replace') if mod else None, symbols=syms)
    def version_info(self):
        out = {}
        for fi in getattr(self.pe, 'FileInfo', []) or []:
            for f in fi:
                if hasattr(f, 'StringTable'):
                    for st in f.StringTable:
                        for k, v in st.entries.items():
                            out[k.decode(errors='replace')] = v.decode(errors='replace')
                if hasattr(f, 'Var'):
                    for v in f.Var:
                        out['Translation'] = str(v.entry)
        return out
    def pdata_functions(self):
        s = self.section('.pdata')
        if not s or not self.is64: return []
        out = []
        for o in range(0, s.Misc_VirtualSize, 12):
            b, e, u = struct.unpack_from('<III', self.img, s.VirtualAddress + o)
            if b and e > b: out.append((b, e))
        return out
    def security_dir(self):
        d = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        return d.VirtualAddress, d.Size
    def overlay(self):
        return self.pe.get_overlay() or b''
