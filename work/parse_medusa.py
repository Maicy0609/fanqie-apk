import base64, struct
raw = base64.b64decode('AvFTZSq6HK9OhF4mOET9SSWcnzMAAAABSdkACAAEAVwOGEUoX3rNCB+faqD69JmZP4keJerRGOANsxvI')
print(len(raw), raw[:8].hex())
# use full string from a fresh capture? we only have prefix here; instead paste full from earlier run
full = 'EPFTZTi6HK9chF4mKkT9STecnzMAAAABRNkgCBAEgU4PGCVAX5SEWNxlRJgfnQMcR7PTqwnGH8W2xULS9N5jUCsAzfA7U2CQpDZzJ/gG1Bu32Px/GbMnGbdgsWq2CFNXvq7EgV148pXkuc7XwQPJuI9SiKoKnyILCX/oObxmOpqyDUPe3CY92RiL3nzNAPc8Cl29nNcox9ZMer+6BONXPxtz2NhrXmJ5vScxR7hndUw315ETkuisAGUQYDz3BJd4SPZRRcbcH2BhH2mWFM3P6BcEbYpdFdt2zrGugB8CqLWdbMzsHh3IxmWQwanmSr0t+Fode/BmJtvJJ8zwI2MlFpve2JAvrPlEkRFAa4P6LucclT+JXl3rnkrpDM8PEYhS3h0WrYeEWdx215tZKM46PFzaFfqmWxFS2KJjU/38s3jm38/LaEamWNPSxnRLVsz+GKVyNfqSKoh7nUgXEDWkgxsDPKcYgd+w2CzWS/nX5ifB08nSh6PHciUpeLOIvZS9y7NGC2X2cKyazvBAGUmUdBTNxc/eAJxzl4u6xsbVbkXGzllnEMOHWTuBZLnEj/QRhYuVLp1ExG6G/8AjhNBrk/QNwE0ZDQduzr6zy0uYpRc8GmMJe28dDR5rrdZkQgtcawgbJCuqRpvWeTwQOYezfKEi2+BtHoLO0amD/YQutnOvgWhmvtK58cMAkE8l8dxKFl/n7e/NGgFwIE7pfl2XGouwCSqsagtkBuEnmYQ1hE4TeGaAIQiEcv87b7HOO64jXCdG/P+PSJrf3nHlH/tyVO9bkA32ZHyl4FqjHI6gKGpTHmPdNTQida/gNqRwQ+X8GRIJuPY11QAYvuWHRcYKmvdrKQMiSOb6vVEWFv7ZXHhngTI8xlhyAvOgrev3G1yQML8E+bZgz13GX7A0OpwAQNkdcadgq92KcGOXLoofQ8/Ltdw67zW3YYY9//////////8AAA=='
raw = base64.b64decode(full)
print('len', len(raw), 'first16', raw[:16].hex())

def rd_varint(buf, i):
    v=0; sh=0
    while True:
        b=buf[i]; i+=1
        v |= (b & 0x7f) << sh
        if not (b & 0x80): break
        sh += 7
    return v, i

def parse(buf, start=0, depth=0, limit=40):
    i=start; n=0
    while i < len(buf) and n < limit:
        key, j = rd_varint(buf, i)
        field = key >> 3; wt = key & 7
        if field == 0 or wt > 5:
            print('  '*depth, f'bad key at {i}'); break
        if wt == 0:
            val, j = rd_varint(buf, j)
            print('  '*depth + f'f{field} varint {val} ({val:#x})')
            i = j
        elif wt == 2:
            ln, j = rd_varint(buf, j)
            if j+ln > len(buf):
                print('  '*depth + f'f{field} len {ln} OVERRUN at {j}'); break
            data = buf[j:j+ln]
            printable = all(32<=c<127 for c in data) and ln>0
            show = data.decode('latin1') if printable else data[:32].hex()
            print('  '*depth + f'f{field} bytes[{ln}] {show[:80]}')
            # try nested parse
            if not printable and ln > 2 and depth < 2:
                try:
                    parse(data, 0, depth+2, limit=12)
                except Exception: pass
            i = j+ln
        elif wt == 1:
            print('  '*depth + f'f{field} fixed64 {buf[j:j+8].hex()}'); i=j+8
        elif wt == 5:
            print('  '*depth + f'f{field} fixed32 {buf[j:j+4].hex()}'); i=j+4
        n += 1
    return i

print('--- parse from offset 4 (after LE32 ts)')
parse(raw, 4)
