#!/usr/bin/env python3
"""Minimal DEX parser: strings, types, methods, class defs, code scanning.

Only what is needed for the metasec v04.10.03 Java<->native boundary study:
class/method enumeration, access flags, native detection, call-site scanning.
"""
import struct

ACC_NATIVE = 0x100
ACC_STATIC = 0x8
ACC_ABSTRACT = 0x400


class Dex:
    def __init__(self, data, name='dex'):
        self.data = data
        self.name = name
        (self.string_ids_size, self.string_ids_off,
         self.type_ids_size, self.type_ids_off,
         self.proto_ids_size, self.proto_ids_off,
         self.field_ids_size, self.field_ids_off,
         self.method_ids_size, self.method_ids_off,
         self.class_defs_size, self.class_defs_off) = struct.unpack_from('<12I', data, 0x38)
        self._strcache = {}
        self._strlist = None
        self._typelist = None
        self._typelist = None

    # ---- primitive tables ----
    def uleb(self, off):
        result = 0
        shift = 0
        while True:
            b = self.data[off]
            off += 1
            result |= (b & 0x7f) << shift
            if not (b & 0x80):
                return result, off
            shift += 7
            if shift > 35:
                raise ValueError('bad uleb')

    def string(self, idx):
        if idx in self._strcache:
            return self._strcache[idx]
        off = struct.unpack_from('<I', self.data, self.string_ids_off + idx * 4)[0]
        _, p = self.uleb(off)
        end = self.data.index(b'\x00', p)
        raw = self.data[p:end]
        # MUTF-8 -> python str (approximation: replace C0 80 with \x00, decode utf-8 with surrogatepass)
        s = raw.replace(b'\xc0\x80', b'\x00').decode('utf-8', 'replace')
        self._strcache[idx] = s
        return s

    def type_desc(self, idx):
        if idx == 0xffffffff:
            return None
        sidx = struct.unpack_from('<I', self.data, self.type_ids_off + idx * 4)[0]
        return self.string(sidx)

    def method_info(self, idx):
        cls_i, proto_i, name_i = struct.unpack_from('<HHI', self.data, self.method_ids_off + idx * 8)
        return self.type_desc(cls_i), self.string(name_i), proto_i

    def proto_sig(self, proto_i):
        shorty_i, ret_i, params_off = struct.unpack_from('<III', self.data, self.proto_ids_off + proto_i * 12)
        parts = []
        if params_off:
            n = struct.unpack_from('<I', self.data, params_off)[0]
            for i in range(n):
                tidx = struct.unpack_from('<H', self.data, params_off + 4 + i * 2)[0]
                parts.append(self.type_desc(tidx))
        return '(' + ''.join(parts) + ')' + self.type_desc(ret_i)

    # ---- class data ----
    def class_defs(self):
        for i in range(self.class_defs_size):
            off = self.class_defs_off + i * 32
            (class_idx, access, superclass_idx, interfaces_off, source_file_idx,
             annotations_off, class_data_off, static_values_off) = struct.unpack_from('<8I', self.data, off)
            yield {
                'idx': i,
                'class_idx': class_idx,
                'desc': self.type_desc(class_idx),
                'access': access,
                'superclass': self.type_desc(superclass_idx) if superclass_idx != 0xffffffff else None,
                'class_data_off': class_data_off,
            }

    def class_data(self, off):
        if not off:
            return None
        p = off
        sf, p = self.uleb(p)
        if_, p = self.uleb(p)
        dm, p = self.uleb(p)
        vm, p = self.uleb(p)
        out = {'static_fields': [], 'instance_fields': [], 'direct_methods': [], 'virtual_methods': []}
        for kind, count in (('static_fields', sf), ('instance_fields', if_)):
            idx = 0
            for _ in range(count):
                d, p = self.uleb(p)
                acc, p = self.uleb(p)
                idx += d
                out[kind].append((idx, acc))
        for kind, count in (('direct_methods', dm), ('virtual_methods', vm)):
            idx = 0
            for _ in range(count):
                d, p = self.uleb(p)
                acc, p = self.uleb(p)
                code_off, p = self.uleb(p)
                idx += d
                out[kind].append((idx, acc, code_off))
        return out

    def methods_of(self, cd):
        """yield (method_idx, access, code_off, is_virtual)"""
        md = self.class_data(cd['class_data_off'])
        if not md:
            return
        for kind in ('direct_methods', 'virtual_methods'):
            for idx, acc, code_off in md[kind]:
                yield idx, acc, code_off, kind == 'virtual_methods'

    # ---- code scanning ----
    @staticmethod
    def iter_instructions(insns):
        """Yield (pc_units, opcode, units...) raw 16-bit units. length computed per opcode."""
        # instruction widths in 16-bit code units by opcode
        i = 0
        n = len(insns)
        while i < n:
            u = insns[i]
            op = u & 0xff
            if op == 0x00:  # nop, or payload pseudo-instruction
                if u == 0x0100:  # packed-switch-payload
                    size = insns[i + 1]
                    yield i, op, 'payload', size
                    i += 4 + size * 2
                    continue
                if u == 0x0200:  # sparse-switch-payload
                    size = insns[i + 1]
                    yield i, op, 'payload', size
                    i += 2 + size * 4
                    continue
                if u == 0x0300:  # fill-array-data-payload
                    width = insns[i + 1]
                    size = (insns[i + 2] << 16) | insns[i + 3]
                    yield i, op, 'payload', size
                    i += 4 + (width * size + 1) // 2
                    continue
                yield i, op, u
                i += 1
                continue
            # width table
            if op in (0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
                      0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                      0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
                      0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
                      0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
                      0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
                      0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61,
                      0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d):
                w = 1
            elif 0x2d <= op <= 0x3d:
                w = 2
            elif 0x44 <= op <= 0x6d:
                w = 2
            elif op in (0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                w = 3
            elif op == 0x03 or op == 0x06 or op == 0x09:
                w = 3
            else:
                # fallback rough width table for remaining ops
                w = None
            if w is None:
                w = Dex._width(op)
            yield i, op, u, insns[i + 1] if w > 1 and i + 1 < n else 0, \
                insns[i + 2] if w > 2 and i + 2 < n else 0, \
                insns[i + 3] if w > 3 and i + 3 < n else 0, \
                insns[i + 4] if w > 4 and i + 4 < n else 0
            i += w

    @staticmethod
    def _width(op):
        W = [1] * 256
        for o in (0x02, 0x05, 0x08):  # move/from16 etc (2 units)
            W[o] = 2
        W[0x03] = 3; W[0x06] = 3; W[0x09] = 3
        for o in (0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                  0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29):
            W[o] = 2
        for o in (0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                  0x39, 0x3a, 0x3b, 0x3c, 0x3d):
            W[o] = 2
        for o in range(0x44, 0x52):  # aget/aput
            W[o] = 2
        for o in range(0x52, 0x5f):  # iget/iput
            W[o] = 2
        for o in range(0x60, 0x6e):  # sget/sput
            W[o] = 2
        for o in range(0x6e, 0x73):  # invoke-kind
            W[o] = 3
        for o in range(0x74, 0x79):  # invoke-kind/range
            W[o] = 3
        for o in (0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c):
            W[o] = 2
        # 0x00 nop 1; 0x01 move 1; 0x04 move-wide 1; 0x07 move-object 1; 0x0a move-result 1;...
        # 0x0b-0x12 return/const 1
        # 0x1a const-string 2; 0x1b const-string/jumbo 3
        W[0x1b] = 3
        # 0x12 const/4 1; 0x13 const/16 2; 0x14 const 3; 0x15 const/high16 2; 0x16 const-wide/16 2
        # 0x17 const-wide/32 2; 0x18 const-wide 5; 0x19 const-wide/high16 2
        W[0x14] = 3; W[0x18] = 5
        # 0x1c-0x1f const-class 2; 0x20 instance-of 2; 0x21 array-length 2; 0x22 new-instance 2; 0x23 new-array 2
        for o in range(0x1c, 0x24):
            W[o] = 2
        # 0x24 filled-new-array 3; 0x25 range 3
        W[0x24] = 3; W[0x25] = 3
        # 0x26 fill-array-data 3; 0x27 throw 1; 0x28 goto 1; 0x29 goto/16 2; 0x2a goto/32 3
        W[0x26] = 3; W[0x2a] = 3
        # 0x2b packed-switch 2; 0x2c sparse-switch 2
        W[0x2b] = 2; W[0x2c] = 2
        for o in range(0x2d, 0x32):  # cmp*
            W[o] = 2
        for o in range(0x32, 0x38):  # if-test
            W[o] = 2
        for o in range(0x38, 0x3e):  # if-testz
            W[o] = 2
        W[0x3e] = 1; W[0x3f] = 1; W[0x40] = 1; W[0x41] = 1; W[0x42] = 1; W[0x43] = 1
        # 0x44-0x51 aget/aput 2; 0x52-0x5f iget/iput 2; 0x60-0x6d sget/sput 2
        # 0x6e-0x78 invoke 3
        # 0x79-0x7a unused
        # 0x7b-0x8f unop 1
        for o in range(0x7b, 0x90):
            W[o] = 1
        # 0x90-0xaf binop 2; 0xb0-0xcf binop/2addr 1; 0xd0-0xd7 binop/lit16 2; 0xd8-0xe2 lit8 2
        for o in range(0x90, 0xb0):
            W[o] = 2
        for o in range(0xd0, 0xe3):
            W[o] = 2
        # 0xe3-0xf9 unused; 0xfa invoke-polymorphic 4; 0xfb range 4; 0xfc invoke-custom 3; 0xfd range 3
        W[0xfa] = 4; W[0xfb] = 4; W[0xfc] = 3; W[0xfd] = 3
        # 0xfe const-method-handle 2; 0xff const-method-type 2
        W[0xfe] = 2; W[0xff] = 2
        return W[op]

    def code_insns(self, code_off):
        if not code_off:
            return []
        regs, ins, outs, tries, dbg, insns_size = struct.unpack_from('<HHHHII', self.data, code_off)
        n = insns_size
        return list(struct.unpack_from('<%dH' % n, self.data, code_off + 16))
