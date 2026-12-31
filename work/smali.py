#!/usr/bin/env python3
"""Tiny smali-like disassembler for the small metasec Java classes."""
import struct

OPS = {
    0x00: 'nop', 0x01: 'move', 0x02: 'move/from16', 0x03: 'move/16',
    0x04: 'move-wide', 0x05: 'move-wide/from16', 0x06: 'move-wide/16',
    0x07: 'move-object', 0x08: 'move-object/from16', 0x09: 'move-object/16',
    0x0a: 'move-result', 0x0b: 'move-result-wide', 0x0c: 'move-result-object',
    0x0d: 'move-exception', 0x0e: 'return-void', 0x0f: 'return', 0x10: 'return-wide',
    0x11: 'return-object', 0x12: 'const/4', 0x13: 'const/16', 0x14: 'const',
    0x15: 'const/high16', 0x16: 'const-wide/16', 0x17: 'const-wide/32',
    0x18: 'const-wide', 0x19: 'const-wide/high16', 0x1a: 'const-string',
    0x1b: 'const-string/jumbo', 0x1c: 'const-class', 0x1d: 'monitor-enter',
    0x1e: 'monitor-exit', 0x1f: 'check-cast', 0x20: 'instance-of',
    0x21: 'array-length', 0x22: 'new-instance', 0x23: 'new-array',
    0x24: 'filled-new-array', 0x25: 'filled-new-array/range', 0x26: 'fill-array-data',
    0x27: 'throw', 0x28: 'goto', 0x29: 'goto/16', 0x2a: 'goto/32',
    0x2b: 'packed-switch', 0x2c: 'sparse-switch',
    0x2d: 'cmpl-float', 0x2e: 'cmpg-float', 0x2f: 'cmpl-double', 0x30: 'cmpg-double',
    0x31: 'cmp-long',
    0x44: 'aget', 0x45: 'aget-wide', 0x46: 'aget-object', 0x47: 'aget-boolean',
    0x48: 'aget-byte', 0x49: 'aget-char', 0x4a: 'aget-short', 0x4b: 'aput',
    0x4c: 'aput-wide', 0x4d: 'aput-object', 0x4e: 'aput-boolean', 0x4f: 'aput-byte',
    0x50: 'aput-char', 0x51: 'aput-short',
    0x52: 'iget', 0x53: 'iget-wide', 0x54: 'iget-object', 0x55: 'iget-boolean',
    0x56: 'iget-byte', 0x57: 'iget-char', 0x58: 'iget-short', 0x59: 'iput',
    0x5a: 'iput-wide', 0x5b: 'iput-object', 0x5c: 'iput-boolean', 0x5d: 'iput-byte',
    0x5e: 'iput-char', 0x5f: 'iput-short',
    0x60: 'sget', 0x61: 'sget-wide', 0x62: 'sget-object', 0x63: 'sget-boolean',
    0x64: 'sget-byte', 0x65: 'sget-char', 0x66: 'sget-short', 0x67: 'sput',
    0x68: 'sput-wide', 0x69: 'sput-object', 0x6a: 'sput-boolean', 0x6b: 'sput-byte',
    0x6c: 'sput-char', 0x6d: 'sput-short',
    0x6e: 'invoke-virtual', 0x6f: 'invoke-super', 0x70: 'invoke-direct',
    0x71: 'invoke-static', 0x72: 'invoke-interface',
    0x74: 'invoke-virtual/range', 0x75: 'invoke-super/range', 0x76: 'invoke-direct/range',
    0x77: 'invoke-static/range', 0x78: 'invoke-interface/range',
    0xfa: 'invoke-polymorphic', 0xfb: 'invoke-polymorphic/range',
    0xfc: 'invoke-custom', 0xfd: 'invoke-custom/range',
    0xfe: 'const-method-handle', 0xff: 'const-method-type',
}
for i, n in enumerate(['add-int', 'sub-int', 'mul-int', 'div-int', 'rem-int', 'and-int',
                       'or-int', 'xor-int', 'shl-int', 'shr-int', 'ushr-int', 'add-long',
                       'sub-long', 'mul-long', 'div-long', 'rem-long', 'and-long', 'or-long',
                       'xor-long', 'shl-long', 'shr-long', 'ushr-long', 'add-float',
                       'sub-float', 'mul-float', 'div-float', 'rem-float', 'add-double',
                       'sub-double', 'mul-double', 'div-double', 'rem-double']):
    OPS[0x90 + i] = n
for i, n in enumerate(['neg-int', 'not-int', 'neg-long', 'not-long', 'neg-float', 'neg-double',
                       'int-to-long', 'int-to-float', 'int-to-double', 'long-to-int',
                       'long-to-float', 'long-to-double', 'float-to-int', 'float-to-long',
                       'float-to-double', 'double-to-int', 'double-to-long', 'double-to-float',
                       'int-to-byte', 'int-to-char', 'int-to-short']):
    OPS[0x7b + i] = n
for i, n in enumerate(['cmp', 'cmp', 'cmp', 'cmp', 'cmp', 'cmp', 'cmp', 'cmp',
                       'cmp', 'cmp', 'cmp', 'cmp', 'cmp', 'cmp', 'cmp', 'cmp',
                       'cmp', 'cmp', 'cmp', 'cmp', 'cmp']):
    pass
for i, n in enumerate(['eq', 'ne', 'lt', 'ge', 'gt', 'le']):
    OPS[0x32 + i] = 'if-' + n
    OPS[0x38 + i] = 'if-' + n + 'z'


def s32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def s16(v):
    return v - (1 << 16) if v & 0x8000 else v


def s8(v):
    return v - (1 << 8) if v & 0x80 else v


def fields_of(dex, mid):
    return dex.method_info(mid)


class Disasm:
    def __init__(self, dex):
        self.dex = dex
        self.lines = []

    def field_info(self, idx):
        cls_i, typ_i, name_i = struct.unpack_from('<HHI', self.dex.data, self.dex.field_ids_off + idx * 8)
        return self.dex.type_desc(cls_i), self.dex.type_desc(typ_i), self.dex.string(name_i)

    def meth_ref(self, idx):
        cls, name, proto = self.dex.method_info(idx)
        return f'{cls}->{name}{self.dex.proto_sig(proto)}'

    def regs(self, count, base=0):
        # simple: v0..v15 as given
        return ','.join(f'v{i}' for i in range(base, count))

    def disasm_method(self, code_off, is_static=False, params_types=(), ret_type='V'):
        d = self.dex
        regs, ins, outs, tries, dbg, insns_size = struct.unpack_from('<HHHHII', d.data, code_off)
        insns = list(struct.unpack_from('<%dH' % insns_size, d.data, code_off + 16))
        # register mapping: last ins_size registers hold parameters
        pcount = (0 if is_static else 1) + sum(2 if p in ('J', 'D') else 1 for p in params_types)
        self.pbase = regs - pcount
        out = []
        for item in d.iter_instructions(insns):
            i = item[0]
            op = item[1]
            u = item[2]
            name = OPS.get(op, f'op_{op:02x}')
            ext = item[3:]
            def reg(r):
                return f'v{r}'
            s = ''
            try:
                if op in (0x01,):
                    a, b = (u >> 8) & 0xf, (u >> 12) & 0xf
                    s = f'v{a}, v{b}'
                elif op in (0x02, 0x05, 0x08):
                    a = (u >> 8) & 0xff
                    b = ext[0]
                    s = f'v{a}, v{b}'
                elif op in (0x03, 0x06, 0x09):
                    a = ext[0]; b = ext[1]
                    s = f'v{a}, v{b}'
                elif op in (0x04, 0x07):
                    a, b = (u >> 8) & 0xf, (u >> 12) & 0xf
                    s = f'v{a}, v{b}'
                elif op == 0x12:
                    a = (u >> 8) & 0xf
                    b = s8((u >> 12) & 0xf) if False else ((u >> 12) & 0xf)
                    s = f'v{a}, #{b}'
                elif op == 0x13:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, #{s16(ext[0])}'
                elif op == 0x14:
                    a = (u >> 8) & 0xff
                    val = ext[0] | (ext[1] << 16)
                    s = f'v{a}, #{s32(val)}'
                elif op == 0x15:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, #{s16(ext[0]) << 16}'
                elif op == 0x1a:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, "{self.dex.string(ext[0])}"'
                elif op == 0x1b:
                    a = (u >> 8) & 0xff
                    idx = ext[0] | (ext[1] << 16)
                    s = f'v{a}, "{self.dex.string(idx)}"'
                elif op == 0x1c:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, {self.dex.type_desc(ext[0])}'
                elif op == 0x1f:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, {self.dex.type_desc(ext[0])}'
                elif op == 0x20:
                    a = (u >> 8) & 0xf
                    b = (u >> 12) & 0xf
                    s = f'v{a}, v{b}, {self.dex.type_desc(ext[0])}'
                elif op == 0x21:
                    a = (u >> 8) & 0xf
                    b = (u >> 12) & 0xf
                    s = f'v{a}, v{b}'
                elif op == 0x22:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, {self.dex.type_desc(ext[0])}'
                elif op == 0x23:
                    a = (u >> 8) & 0xf
                    b = (u >> 12) & 0xf
                    s = f'v{a}, v{b}, {self.dex.type_desc(ext[0])}'
                elif op == 0x24:
                    cnt = (u >> 12) & 0xf
                    t = ext[0]
                    rg = ext[0]  # not exact; 35c layout: A=count|G, B=idx, C..F = args in second unit
                    s = f'{{{self._arg_regs(insns[i + 2], cnt)}}}, {self.meth_ref(ext[0])}'
                elif op in (0x6e, 0x6f, 0x70, 0x71, 0x72):
                    cnt = (u >> 12) & 0xf
                    midx = ext[0]
                    s = f'{{{self._arg_regs(insns[i + 2], cnt)}}}, {self.meth_ref(midx)}'
                elif op in (0x74, 0x75, 0x76, 0x77, 0x78):
                    cnt = (u >> 8) & 0xff
                    midx = ext[0]
                    start = ext[1]
                    s = f'{{{self.regs(start, start + cnt)}}}, {self.meth_ref(midx)}'
                elif 0x44 <= op <= 0x51:
                    a = (u >> 8) & 0xff
                    b = (u >> 12) & 0xf
                    c = ext[0] & 0xff
                    s = f'v{a}, v{b}, v{c}'
                elif 0x52 <= op <= 0x5f:
                    a = (u >> 8) & 0xf
                    b = (u >> 12) & 0xf
                    c, t, n = self.field_info(ext[0])
                    s = f'v{a}, v{b}, {c}->{n}:{t}'
                elif 0x60 <= op <= 0x6d:
                    a = (u >> 8) & 0xff
                    c, t, n = self.field_info(ext[0])
                    s = f'v{a}, {c}->{n}:{t}'
                elif op in (0x0a, 0x0b, 0x0c):
                    s = f'v{(u >> 8) & 0xff}'
                elif op in (0x0d,):
                    s = f'v{(u >> 8) & 0xff}'
                elif op in (0x0f, 0x10, 0x11):
                    s = f'v{(u >> 8) & 0xff}'
                elif op in (0x28,):
                    s = f'{s8((u >> 8) & 0xff) + i:#x}'
                elif op in (0x29,):
                    s = f'{s16(ext[0]) + i:#x}'
                elif op in (0x2a,):
                    s = f'{s32(ext[0] | (ext[1] << 16)) + i:#x}'
                elif op in (0x32, 0x33, 0x34, 0x35, 0x36, 0x37):
                    a = (u >> 8) & 0xf
                    b = (u >> 12) & 0xf
                    s = f'v{a}, v{b}, {s16(ext[0]) + i:#x}'
                elif op in (0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d):
                    a = (u >> 8) & 0xff
                    s = f'v{a}, {s16(ext[0]) + i:#x}'
                elif op in (0x2b, 0x2c):
                    s = f'v{(u >> 8) & 0xff}, {s32(ext[0]) + i:#x}'
                elif op == 0x26:
                    a = (u >> 8) & 0xff
                    s = f'v{a}, {ext[0]:#x}'
                elif op == 0x27:
                    s = f'v{(u >> 8) & 0xff}'
                elif 0x90 <= op <= 0xaf:
                    a = (u >> 8) & 0xff
                    b = (u >> 12) & 0xf
                    s = f'v{a}, v{b}, v{ext[0]}'
                elif 0x7b <= op <= 0x8f:
                    a = (u >> 8) & 0xf
                    b = (u >> 12) & 0xf
                    s = f'v{a}, v{b}'
                elif op == 0x00:
                    s = ''
                else:
                    s = f'raw={u:#06x} ' + ','.join(f'{e:#06x}' for e in ext if e is not None)
            except Exception as e:
                s = f'<err {e}> raw={u:#06x}'
            out.append((i, f'  {i:04x}: {name:24} {s}'))
        return out

    @staticmethod
    def _arg_regs(unit, count):
        # unit: C, D, E, F nibbles (low->high), G is low nibble of first unit A
        c = unit & 0xf
        d = (unit >> 4) & 0xf
        e = (unit >> 8) & 0xf
        f = (unit >> 12) & 0xf
        return ','.join(f'v{x}' for x in (c, d, e, f)[:min(count, 4)])

    def disasm_class(self, dex, desc):
        for cd in dex.class_defs():
            if cd['desc'] == desc:
                print(f'### {dex.name} {desc} (super {cd["superclass"]}, acc={cd["access"]:#x})')
                md = dex.class_data(cd['class_data_off'])
                if not md:
                    continue
                for kind in ('direct_methods', 'virtual_methods'):
                    for midx, acc, code_off in md[kind]:
                        cls, name, proto = dex.method_info(midx)
                        sig = dex.proto_sig(proto)
                        print(f'  .method {kind[:-8]} {"static " if acc & 8 else ""}{"native " if acc & 0x100 else ""}{"abstract " if acc & 0x400 else ""}{name}{sig} acc={acc:#x} code={code_off:#x}')
                        if code_off:
                            ret = sig.split(')')[-1]
                            params = [p for p in sig[1:sig.index(')')].split(';') if p]
                            # better param split
                            body = sig[1:sig.index(')')]
                            types = []
                            i = 0
                            while i < len(body):
                                ch = body[i]
                                if ch == '[':
                                    j = i
                                    while body[j] == '[':
                                        j += 1
                                    if body[j] == 'L':
                                        k = body.index(';', j)
                                        types.append(body[i:k + 1]); i = k + 1
                                    else:
                                        types.append(body[i:j + 1]); i = j + 1
                                elif ch == 'L':
                                    k = body.index(';', i)
                                    types.append(body[i:k + 1]); i = k + 1
                                else:
                                    types.append(ch); i += 1
                            for _, line in self.disasm_method(code_off, bool(acc & 8), types, ret):
                                print(line)
                return True
        return False
