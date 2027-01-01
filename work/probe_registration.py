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
print('security_handle', hex(sh))

def pair_list(spec):
    if not (spec and spec[0] == 'objarray'):
        return str(spec)[:200]
    out = []
    for hh in spec[1]:
        s2 = jni.resolve(hh)
        out.append(s2[1] if s2 and s2[0] == 'string' else repr(s2))
    return out

def try_sf(url, headers=None):
    if headers is None:
        headers = ['user-agent', 'com.dragon.read/74732 (Linux; U; Android 12; zh_CN)', 'accept-encoding', 'gzip']
    arr = jni.new_stringarray(headers) if headers is not None else None
    r = call(0x3000001, 0, sh, url, arr)
    sp = jni.resolve(r) if r else None
    out = pair_list(sp)
    print('URL:', url[:150])
    print('  ->', out)
    return out

base_reg = dict(
    aid='1967', app_name='novel', app_type='normal', appTheme='light', ac='wifi',
    channel='xiaomi_1967_64', cpu_support64='true', device_brand='Xiaomi', device_platform='android',
    device_type='MI%2012', dpi='560', host_abi='arm64-v8a', is_android_pad='0', language='zh',
    manifest_version_code='74732', mcc_mnc='46007', minor_status='0', need_personal_recommend='1',
    openudid='0123456789abcdef', os='android', os_api='29', os_version='10', package='com.dragon.read',
    resolution='1440*2392', ssmix='a', ts='1700000100', tt_data='a', update_version_code='74732',
    version_code='74732', version_name='7.4.7.32', _rticket='1700000100123', cdid='11111111-2222-4333-8444-555555555555',
)
from urllib.parse import urlencode
asorted = urlencode(sorted(base_reg.items()))
reg_q = asorted
alert_q = urlencode(sorted({**base_reg, 'device_id': '7501234567890', 'iid': '7509876543210'}.items()))

urls = [
    ('normal-api', 'https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'),
    ('device_register', 'https://log.snssdk.com/service/2/device_register/?' + reg_q),
    ('app_alert_check', 'https://ichannel.snssdk.com/service/2/app_alert_check/?' + alert_q),
    ('activate_premium', 'https://api5-normal-sinfonlinea.fqnovel.com/reading/user/privilege/add/v/?aid=1967&app_name=novelapp&channel=0&device_id=7501234567890&device_platform=android&device_type=MI+12&iid=7509876543210&manifest_version_code=61532&os_version=0&update_version_code=61532&version_code=61532&version_name=6.1.5.32'),
    ('register_key', 'https://reading.snssdk.com/reading/crypt/registerkey?aid=1967&app_name=novelapp&channel=0&device_id=7501234567890&device_platform=android&iid=7509876543210&os_version=0&version_code=6.1.5.32&version_name=6.1.5.32'),
    ('device_register_65132', 'https://log.snssdk.com/service/2/device_register/?' + urlencode(sorted({**base_reg, 'manifest_version_code': '65132', 'version_code': '65132', 'version_name': '6.5.1.32', 'update_version_code': '65132'}.items()))),
    ('no_aid_log', 'https://log.snssdk.com/service/2/device_register/?version_code=74732&device_platform=android'),
    ('no_aid_api', 'https://api.fqnovel.com/reading/bookapi/book/?version_code=74732'),
]
for name, url in urls:
    print('=====', name)
    try_sf(url)
