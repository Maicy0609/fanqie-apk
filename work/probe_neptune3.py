import sys, json, re
sys.path.insert(0, '.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *

ld, jni = boot()
src = open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic = re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967", "", "", lic, "v04.10.03.04-bugfix", "", "", "", "", "", "0", "-1", "99999", "", "0", [], []]
nv = json.dumps(cfg, separators=(',', ':'))

def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    try:
        return call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('  fault', hex(cmd), e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
        return None

ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
call(0x4000001, 0, 0, nv, None)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback', '12345', 'ws_callback', '67890']))
sh = jni.security_handle

def pair_list(spec):
    if not (spec and spec[0] == 'objarray'):
        return str(spec)[:200]
    out = []
    for hh in spec[1]:
        s2 = jni.resolve(hh)
        out.append(s2[1] if s2 and s2[0] == 'string' else repr(s2))
    return out

def try_sf(label, url, headers=None, i2=0):
    if headers is None:
        headers = ['user-agent', 'com.dragon.read/74732 (Linux; U; Android 12; zh_CN)', 'accept-encoding', 'gzip']
    arr = jni.new_stringarray(headers)
    r = call(0x3000001, i2, sh, url, arr)
    sp = jni.resolve(r) if r else None
    out = pair_list(sp)
    print(label, '=>', out[:4], 'len', len(out))
    return out

cases = [
    ('no_query', 'https://api.fqnovel.com/reading/bookapi/book/'),
    ('foo', 'https://api.fqnovel.com/reading/bookapi/book/?foo=bar'),
    ('aid_empty', 'https://api.fqnovel.com/reading/bookapi/book/?aid='),
    ('aid_zero', 'https://api.fqnovel.com/reading/bookapi/book/?aid=0'),
    ('aid_1967', 'https://api.fqnovel.com/reading/bookapi/book/?aid=1967'),
    ('aid_8662', 'https://api.fqnovel.com/reading/bookapi/book/?aid=8662'),
    ('AID_upper', 'https://api.fqnovel.com/reading/bookapi/book/?AID=1967'),
    ('xaid', 'https://api.fqnovel.com/reading/bookapi/book/?xaid=1967'),
    ('aid_space', 'https://api.fqnovel.com/reading/bookapi/book/?aid=1967&x=1'),
    ('aid_in_frag', 'https://api.fqnovel.com/reading/bookapi/book/#?aid=1967'),
    ('aid_in_path', 'https://api.fqnovel.com/reading/bookapi/book/aid=1967'),
    ('no_query_2', 'https://api.fqnovel.com/reading/bookapi/book/'),
    ('noscheme', 'api.fqnovel.com/reading/bookapi/book/'),
    ('empty', ''),
]
for label, url in cases:
    try_sf(label, url)

print('--- i2 values on no-aid')
for i2 in (1, 2, 3):
    try_sf(f'noquery_i2={i2}', 'https://api.fqnovel.com/reading/bookapi/book/', i2=i2)

print('--- header variation on no-aid')
try_sf('hdr_empty', 'https://api.fqnovel.com/reading/bookapi/book/', headers=[])
try_sf('hdr_extra', 'https://api.fqnovel.com/reading/bookapi/book/', headers=['x-test', 'abc', 'x-ss-stub', 'deadbeef'])
