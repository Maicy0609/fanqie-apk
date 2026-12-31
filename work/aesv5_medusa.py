import re, json, struct, base64, hashlib

# parse SBOX_HEX from repo v5_tables.rs
src = open('../../fanqie-api-collection/crates/fqapi-core/src/sign/v5_tables.rs', encoding='utf-8').read()
m = re.search(r'SBOX_HEX: &str = concat!\((.*?)\);', src, re.S)
hexs = re.findall(r'"([0-9a-f]+)"', m.group(1))
SBOX = bytes.fromhex(''.join(hexs))
assert len(SBOX) == 1024

INITIAL = [0xbbb5de72, 0xd4638d5b, 0x92a5f73b, 0x89f8a1c9]
CON = [[2,0,3,1],[1,3,2,0],[3,2,1,0],[2,3,1,0]]
ORDER = [[0,9,14,15,4,13,2,7,8,1,6,3,12,5,10,11],
         [0,9,14,11,4,13,2,3,8,1,6,15,12,5,10,7],
         [0,9,14,3,4,13,2,15,8,1,6,11,12,5,10,7],
         [0,9,14,15,4,13,2,3,8,1,6,11,12,5,10,7]]

class AesV5:
    def __init__(self, key16, ts):
        word = ts & 3
        initial = INITIAL[word]
        sbox = SBOX[word*256:(word+1)*256]
        ib = initial.to_bytes(4, 'little')
        expanded = bytearray(48)
        expanded[0:16] = ib * 4
        for i in range(16): expanded[i] ^= key16[i]
        rotation = 8
        for index in range(4, 12):
            at = 4*(index-1)
            a,b,c,d = expanded[at], expanded[at+1], expanded[at+2], expanded[at+3]
            if index & 3 == 0:
                mixed = (((initial >> (rotation & 24)) ^ sbox[b]) & 0xff)
                b, c, d, a = sbox[c], sbox[d], sbox[a], mixed
            rotation = (rotation + 2) & 0xFFFFFFFF
            expanded[at+4] = a ^ expanded[at-12]
            expanded[at+5] = b ^ expanded[at-11]
            expanded[at+6] = c ^ expanded[at-10]
            expanded[at+7] = d ^ expanded[at-9]
        self.keys = [bytes(expanded[i*4:i*4+4]) for i in range(12)]
        self.sbox = sbox
        self.con = CON[word]
        self.order = ORDER[word]
        self.inv_sbox = [0]*256
        for i,v in enumerate(sbox): self.inv_sbox[v] = i
        self.inv_con = [0]*4
        for i,v in enumerate(self.con): self.inv_con[v] = i
        self.inv_order = [0]*16
        for i,v in enumerate(self.order): self.inv_order[v] = i

    def add_con(self, rows, start):
        for r in range(4):
            for c in range(4):
                rows[r][c] ^= self.keys[start+r][self.con[c]]

    @staticmethod
    def xtime(x): return ((x << 1) & 0xff) ^ (0x1b if x & 0x80 else 0)
    @staticmethod
    def mul(a, b):
        # gmul in GF(2^8)
        p = 0
        for _ in range(8):
            if b & 1: p ^= a
            a = ((a << 1) & 0xff) ^ (0x1b if a & 0x80 else 0)
            b >>= 1
        return p

    def block(self, value):
        rows = [list(value[r*4:r*4+4]) for r in range(4)]
        self.add_con(rows, 0)
        for rnd in (1,2):
            for r in range(4):
                for c in range(4):
                    rows[r][c] = self.sbox[rows[r][c]]
            prev = [row[:] for row in rows]
            for r in range(4):
                rows[r] = prev[self.con[r]][:]
            flat = [rows[r][c] for r in range(4) for c in range(4)]
            newrows = [[0]*4 for _ in range(4)]
            for idx in range(16):
                newrows[idx//4][idx%4] = flat[self.order[idx]]
            rows = newrows
            if rnd == 1:
                for r in range(4):
                    p = rows[r][:]
                    for c in range(4):
                        rows[r][c] = p[self.con[c]]
                for c in range(4):
                    s = rows[0][c]^rows[1][c]^rows[2][c]^rows[3][c]
                    f = rows[0][c]
                    rows[0][c] ^= s ^ self.xtime(rows[0][c]^rows[1][c])
                    rows[1][c] ^= s ^ self.xtime(rows[1][c]^rows[2][c])
                    rows[2][c] ^= s ^ self.xtime(rows[2][c]^rows[3][c])
                    rows[3][c] ^= s ^ self.xtime(rows[3][c]^f)
            self.add_con(rows, rnd*4)
        for r in range(4):
            for c in range(4):
                rows[r][c] ^= self.keys[4+r][c]
        return bytes(rows[r][c] for r in range(4) for c in range(4))

    def inv_block(self, value):
        rows = [list(value[r*4:r*4+4]) for r in range(4)]
        # undo final key xor (keys[4..8], plain column order)
        for r in range(4):
            for c in range(4):
                rows[r][c] ^= self.keys[4+r][c]
        # undo round 2 add_con (start 8): plain XOR with con[c] indexing
        for r in range(4):
            for c in range(4):
                rows[r][c] ^= self.keys[8+r][self.con[c]]
        # undo round2: flat perm inverse
        newrows = [[0]*4 for _ in range(4)]
        for idx in range(16):
            newrows[idx//4][idx%4] = rows[idx//4][idx%4]  # placeholder
        # reverse of: newrows[idx//4][idx%4] = flat[order[idx]] -> flat[order[idx]] = newrows[idx//4][idx%4]
        flat = [0]*16
        flat_cur = [rows[r][c] for r in range(4) for c in range(4)]
        for idx in range(16):
            flat[self.order[idx]] = flat_cur[idx]
        rows = [[flat[r*4+c] for c in range(4)] for r in range(4)]
        # reverse row perm: rows[r] = prev[con[r]] -> prev[con[r]] = rows[r]
        prev = [None]*4
        for r in range(4): prev[self.con[r]] = rows[r]
        rows = prev
        # reverse sbox
        for r in range(4):
            for c in range(4):
                rows[r][c] = self.inv_sbox[rows[r][c]]
        # undo round1 add_con (start 4)
        for r in range(4):
            for c in range(4):
                rows[r][c] ^= self.keys[4+r][self.con[c]]
        # undo round1 mixcolumns: rows_before_mix after premutation p: rows[r][c] = p[con[c]]
        # forward mix columns operates on rows (which had p[con[c]] arrangement):
        # define y[c][r] = rows[r][c]; invert MixColumns
        INV = [[0x0e,0x0b,0x0d,0x09],[0x09,0x0e,0x0b,0x0d],[0x0d,0x09,0x0e,0x0b],[0x0b,0x0d,0x09,0x0e]]
        # build state after mix from rows
        mixed = [[rows[r][c] for r in range(4)] for c in range(4)]  # column c has rows 0..3
        # inverse mix each column
        unmix = [[0]*4 for _ in range(4)]
        for c in range(4):
            col = [mixed[c][r] for r in range(4)]
            out = [0]*4
            for r in range(4):
                v = 0
                for k in range(4):
                    v ^= self.mul(INV[r][k], col[k])
                out[r] = v
            unmix[c] = out
        rows = [[unmix[c][r] for c in range(4)] for r in range(4)]
        # undo p[c] permutation: rows[r][c] = p[con[c]] -> p[con[c]] = rows[r][c]
        p = [[0]*4 for _ in range(4)]
        for r in range(4):
            for c in range(4):
                p[r][self.con[c]] = rows[r][c]
        rows = p
        # undo round1: reverse flat perm and row perm again? Wait order of round1 ops:
        # sbox -> row perm (prev[con[row]]) -> flat perm (rows = flat[order]) -> p perm (con[col]) -> mix
        # So after undoing mix -> p perm reverse -> flat perm reverse -> row perm reverse -> inv sbox
        flat_cur = [rows[r][c] for r in range(4) for c in range(4)]
        flat = [0]*16
        for idx in range(16): flat[self.order[idx]] = flat_cur[idx]
        rows = [[flat[r*4+c] for c in range(4)] for r in range(4)]
        prev = [None]*4
        for r in range(4): prev[self.con[r]] = rows[r]
        rows = prev
        for r in range(4):
            for c in range(4):
                rows[r][c] = self.inv_sbox[rows[r][c]]
        # undo add_con at start 0
        for r in range(4):
            for c in range(4):
                rows[r][c] ^= self.keys[0+r][self.con[c]]
        return bytes(rows[r][c] for r in range(4) for c in range(4))

    WIRE=[6,5,3,4,2,7,1,0]
    COMPACT=[1,7,3,6,2,0,4,5]

    def encrypt(self, source, iv):
        plain = bytearray(32)
        for index in range(31):
            for pos in range(8):
                bit = (source[index*8+pos] >> self.WIRE[pos]) & 1
                plain[index] |= bit << self.COMPACT[pos]
        plain[31] = 1
        head = bytearray(16)
        for i in range(16): head[i] = plain[i] ^ iv[i]
        first = self.block(bytes(head))
        tail = bytearray(16)
        for i in range(16): tail[i] = plain[16+i] ^ first[i]
        second = self.block(bytes(tail))
        bits = first + second
        out = bytearray(source)
        for index in range(31):
            for pos in range(8):
                at = index*8+pos
                bit = (bits[index] >> self.COMPACT[pos]) & 1
                out[at] = (out[at] & ~(1 << self.WIRE[pos])) | (bit << self.WIRE[pos])
        return bytes([bits[31]]) + bytes(out)

    def decrypt(self, ct, iv):
        # ct = [bits31] + source_mutated
        bits = bytearray(32)
        bits[31] = ct[0]
        srcmut = ct[1:]
        for index in range(31):
            for pos in range(8):
                at = index*8+pos
                b = (srcmut[at] >> self.WIRE[pos]) & 1
                bits[index] |= b << self.COMPACT[pos]
        first = bytes(bits[:16]); second = bytes(bits[16:32])
        plain = bytearray(32)
        p1 = self.inv_block(first)
        for i in range(16): plain[i] = p1[i] ^ iv[i]
        p2 = self.inv_block(second)
        for i in range(16): plain[16+i] = p2[i] ^ first[i]
        # plain[31] should be 1
        source = bytearray(srcmut)
        for index in range(31):
            for pos in range(8):
                at = index*8+pos
                bit = (plain[index] >> self.COMPACT[pos]) & 1
                source[at] = (source[at] & ~(1 << self.WIRE[pos])) | (bit << self.WIRE[pos])
        return bytes(source), plain

if __name__ == '__main__':
    # self test roundtrip
    import os
    key = os.urandom(16); iv = os.urandom(16); ts = 1700000000
    a = AesV5(key, ts)
    src = bytearray(os.urandom(300))
    ct = a.encrypt(bytes(src), iv)
    back, plain = a.decrypt(ct, iv)
    print('roundtrip', bytes(src) == back, plain[31])
    # try decrypt captured medusa
    cap = json.load(open('v041003_capture.json'))
    H = cap['headers']
    raw = base64.b64decode(H['X-Medusa'])
    print('medusa raw len', len(raw), 'first8', raw[:8].hex())
    ts = 1700000000 if False else int(H['X-Khronos'])
    prefix = raw[:4]
    # recover ts from prefix: prefix = le32(5) ^ le32(ts)
    p = bytes([prefix[0]^5, prefix[1], prefix[2], prefix[3]])
    ts2 = struct.unpack('<I', p)[0]
    print('ts from khronos', ts, hex(ts), 'ts from prefix', ts2, hex(ts2))
    SIGN_KEY = bytes([0xb2,0x3c,0x2a,0x47,0x0a,0x20,0xd1,0x05,0xdc,0x3f,0x8c,0x44,0x38,0xf8,0x27,0x2e,
                      0xd4,0x6d,0x6c,0x89,0xff,0xdc,0xde,0xdd,0x51,0x08,0x69,0x8d,0x26,0xe9,0x48,0x9d])
    key = hashlib.md5(SIGN_KEY[:16]).digest()
    iv = hashlib.md5(SIGN_KEY[16:]).digest()
    med = raw[24:]
    for label, t in (('khronos', ts), ('prefix_ts', ts2)):
        a = AesV5(key, t)
        src, plain = a.decrypt(med, iv)
        print(label, 'decrypt head:', src[:32].hex(), 'plain31', plain[31])
        if 20 <= len(src):
            print('   src[0:8]=', src[:8].hex(), 'as packed: flag', hex(src[0]) if src else None)
