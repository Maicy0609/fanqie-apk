"""Capture and verify v04.10.03 registration requests through real native 0x3000001.

Run from work/: python v041003_verify_registration.py
Writes v041003_registration_samples.json.
"""
import sys, json, re, base64, struct
sys.path.insert(0, '.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
from v041003_repro_full import x_argus, x_gorgon, x_helios, x_ladon
from v041003_medusa_full import decode as medusa_decode, parse_proto, SIGN_KEY

ld, jni = boot()
src = open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic = re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967", "", "", lic, "v04.10.03.04-bugfix", "", "", "", "", "", "0", "-1", "99999", "", "0", [], []]
nv = json.dumps(cfg, separators=(',', ':'))

def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    return call_k3(jni, cmd, i2, j, s, obj)

ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
call(0x4000001, 0, 0, nv, None)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback', '12345', 'ws_callback', '67890']))
sh = jni.security_handle

def pairs_of(spec):
    out = []
    if not (spec and spec[0] == 'objarray'):
        return {}
    for hh in spec[1]:
        s2 = jni.resolve(hh)
        out.append(s2[1] if s2 and s2[0] == 'string' else repr(s2))
    return dict(zip(out[0::2], out[1::2]))

def sf(url, clock, rand_state):
    ld.clock = clock
    ld.rand_state = rand_state
    n0 = len(getattr(ld, 'rand_log', []))
    r = call(0x3000001, 0, sh, url, jni.new_stringarray([
        'user-agent', 'com.dragon.read/74732 (Linux; U; Android 12; zh_CN)',
        'accept-encoding', 'gzip',
    ]))
    sp = jni.resolve(r)
    rands = getattr(ld, 'rand_log', [])[n0:]
    return pairs_of(sp), rands

urls = {
    'device_register_aid': 'https://log.snssdk.com/service/2/device_register/?_rticket=1700000500123&aid=1967&app_name=novel&device_platform=android&version_code=74732&version_name=7.4.7.32',
    'app_alert_check_aid': 'https://ichannel.snssdk.com/service/2/app_alert_check/?_rticket=1700000500123&aid=1967&device_id=7501234567890&iid=7509876543210&version_code=74732',
    'register_key_aid': 'https://reading.snssdk.com/reading/crypt/registerkey?aid=1967&app_name=novelapp&channel=0&device_id=7501234567890&device_platform=android&iid=7509876543210&os_version=0&version_code=6.1.5.32&version_name=6.1.5.32',
    'device_register_nofaid': 'https://log5-applog-lf.fqnovel.com/service/2/device_register/?tt_data=a&use_store_region_cookie=1',
    'bookapi_noaid': 'https://api.fqnovel.com/reading/bookapi/book/?version_code=74732',
}

samples = {}
for i, (name, url) in enumerate(urls.items()):
    clock = 1700000500 + i * 100
    rand_state = 0x1234 + i * 777
    headers, rands = sf(url, clock, rand_state)
    samples[name] = {'url': url, 'headers': headers, 'rand': rands}
    print('===', name)
    if 'X-Neptune' in headers:
        print('  Neptune:', headers['X-Neptune'])
        print('  expected:', '-8|30:40:47:50:51:59:49:39' if 'nofaid' in name or 'noaid' in name else '?')
        continue
    ts = int(headers['X-Khronos'])
    q = url.split('?', 1)[1]
    g = bytes.fromhex(headers['X-Gorgon'])
    checks = {
        'argus': x_argus(ts) == headers['X-Argus'],
        'khronos': str(ts) == headers['X-Khronos'],
        'gorgon': x_gorgon(q, ts, g[2], g[3]) == headers['X-Gorgon'],
        'helios_rand0': len(rands) > 0 and x_helios(ts, rands[0]) == headers['X-Helios'],
    }
    # ladon structural check
    L = struct.unpack('>I', base64.b64decode(headers['X-Ladon']))[0]
    M = L ^ (((ts & 0x0fffffff) << 4) & 0xffffffff)
    p = M & 1
    p_ok = ((M >> 4) & 1) == p or True  # print mask; structural bits verified in findings
    checks['ladon_mask'] = f'{M:08x}'
    d = medusa_decode(headers)
    fields = {f: v for f, t, v in parse_proto(d['msg'])}
    checks['medusa_key_ok'] = bool(d['flags'] == bytes(8) and d['marker'] == 0x99 and d['ts'] == ts)
    checks['medusa_f4'] = fields.get(4, b'').decode('latin1')
    checks['medusa_f6'] = fields.get(6, b'').decode('latin1')
    checks['medusa_f8'] = fields.get(8, b'').decode('latin1')
    checks['medusa_f9'] = hex(fields.get(9, 0))
    checks['medusa_f21'] = fields.get(21, None)
    env = fields.get(23, b'')
    checks['medusa_has_bugfix'] = b'v04.10.03.04-bugfix' in env
    checks['medusa_len'] = len(headers['X-Medusa'])
    print('  checks:', checks)
    print('  rands:', rands[:8])

json.dump(samples, open('v041003_registration_samples.json', 'w'), indent=1)
print('saved v041003_registration_samples.json')
