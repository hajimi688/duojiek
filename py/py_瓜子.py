# -*- coding: utf-8 -*-
# 瓜子影视 (csp_Gz360) —— OK影视 / TVBox Python 源
# 对齐瓜子影视 App：多线路映射、全清晰度、4K 优先并校验、播放前可用性检测
import sys
import os
import re
import json
import time
import random
import base64
import hashlib
import hmac
import uuid
import struct
import gzip
import urllib.request
import urllib.error
import urllib.parse
import socket

sys.path.append('..')
try:
    from base.spider import Spider as _BaseSpider
except Exception:
    _BaseSpider = object

# ---------------------------------------------------------------- 常量
DOMAINS = [
    'https://api.h27sq4f.com',
    'https://api.wbhxjjv.com',
    'https://sdapi.e2wu4ht.com',
    'https://sdapi.7wstgq6.com',
    'https://apinew.uozvr.com',
]

# ---------------------------------------------------------------- DNS 强制解析（修复电信通/联通无数据）
# 原理：部分运营商 DNS 会把上面的 API 域名解析到错误 IP 或直接不返回，
# 造成「电信能加载、联通无数据」。这里用纯标准库 UDP 查询公共 DNS 拿到 A 记录，
# 再替换 socket.getaddrinfo 的返回 IP。HTTPS 的 SNI / Host 仍使用原域名，
# 因此证书校验不受影响；公共 DNS 全部失败时自动回退系统 DNS。
DNS_ENABLED = True
PUBLIC_DNS = ['114.114.114.114', '114.114.115.115', '223.5.5.5', '119.29.29.29', '8.8.8.8']
DNS_TTL = 300          # 解析结果缓存秒数
DNS_TIMEOUT = 3        # 单个 DNS 查询超时

# 请求加速：并发请求所有域名谁先成功用谁，替代原来的串行逐个重试。
# 正常网络下第一个域名就返回，几乎无感；域名挂掉时从 15s×5 降到约 15s。
REQ_CONCURRENT = True
REQ_TIMEOUT = 10       # 单个域名请求超时（原来 15s）
PROBE_TIMEOUT = 3      # 播放链接探测超时（原来 5s，探测只是取前 8KB）
FORCE_HOSTS = set()    # 需要强制解析的域名（脚本内置 + 自定义 sites）
DNS_CACHE = {}         # host -> (ip, expire_ts)
DNS_LOG = []           # 最近解析日志，便于在源调试里查看

_ORIG_GETADDRINFO = socket.getaddrinfo


def _reg_force_hosts(domains):
    for u in domains or []:
        try:
            h = urllib.parse.urlparse(str(u)).hostname
            if h:
                FORCE_HOSTS.add(h.lower())
        except Exception:
            pass


def _skip_dns_name(data, pos):
    while pos < len(data):
        ln = data[pos]
        if ln & 0xc0:            # 压缩指针
            return pos + 2
        if ln == 0:
            return pos + 1
        pos += 1 + ln
    return pos


def _dns_query_a(host, server, timeout):
    tid = random.randint(0, 0xffff)
    q = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0)  # RD 标志，1 条查询
    for part in host.split('.'):
        if not part:
            continue
        try:
            lbl = part.encode('ascii')
        except Exception:
            lbl = part.encode('idna')
        q += bytes([len(lbl)]) + lbl
    q += b'\x00' + struct.pack('!HH', 1, 1)             # QTYPE=A, QCLASS=IN
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.settimeout(timeout)
    try:
        sk.sendto(q, (server, 53))
        data, _ = sk.recvfrom(4096)
    finally:
        sk.close()
    if len(data) < 12:
        return []
    rid, flags, qd, an, _, _ = struct.unpack('!HHHHHH', data[:12])
    if rid != tid or not (flags & 0x8000):
        return []
    pos = 12
    for _ in range(qd):
        pos = _skip_dns_name(data, pos)
        pos += 4
    ips = []
    for _ in range(an):
        pos = _skip_dns_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, rclass, _, rdlen = struct.unpack('!HHIH', data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


def _resolve_public(host):
    now = time.time()
    hit = DNS_CACHE.get(host)
    if hit and hit[1] > now:
        return hit[0]
    # 并发向所有公共 DNS 查询，取最先返回的 IP；避免串行逐个等待
    import threading
    got = {}
    done = threading.Event()
    counter = {'n': 0}
    lock = threading.Lock()

    def worker(srv):
        try:
            ips = _dns_query_a(host, srv, DNS_TIMEOUT)
            if ips and not done.is_set():
                got['ip'] = (ips[0], srv)
                done.set()
        except Exception as e:
            DNS_LOG.append('dns %s via %s ERR %s' % (host, srv, e))
        finally:
            with lock:
                counter['n'] += 1
                if counter['n'] >= len(PUBLIC_DNS):
                    done.set()

    threads = [threading.Thread(target=worker, args=(srv,), daemon=True) for srv in PUBLIC_DNS]
    for t in threads:
        t.start()
    done.wait(DNS_TIMEOUT + 1)
    if 'ip' in got:
        ip, srv = got['ip']
        DNS_CACHE[host] = (ip, now + DNS_TTL)
        DNS_LOG.append('dns %s -> %s via %s' % (host, ip, srv))
        if len(DNS_LOG) > 20:
            del DNS_LOG[:-20]
        return ip
    return None


def _patched_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if DNS_ENABLED and host and host.lower() in FORCE_HOSTS:
        ip = _resolve_public(host.lower())
        if ip:
            try:
                return _ORIG_GETADDRINFO(ip, port, family, type, proto, flags)
            except Exception:
                pass
    return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)


_reg_force_hosts(DOMAINS)
socket.getaddrinfo = _patched_getaddrinfo

SIGN_SALT = '*&zvdvdvddbfikkkumtmdwqppp?|4Y!s!2br'
HDR_CODE = 'GZ0055'
HDR_VERSION = '2610029'
HDR_PKG = 'com.i2903b2333.sfd10a7f80.j3c629c14020261203'
HDR_VER = '3.0.6.4'
HDR_UA = 'okhttp/3.12.0'
RAND_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

BUILD_RELEASE = '12'
BUILD_MODEL = 'RMX5010'
BUILD_ID = 'SP1A.210812.016'
MANUFACTURER = 'realme'
IMG_UA = '@User-Agent=Dalvik/2.1.0 (Linux; U; Android ' + BUILD_RELEASE + '; ' + BUILD_MODEL + ' Build/' + BUILD_ID + ')'
PHONE_MODEL = (MANUFACTURER + '-' + BUILD_MODEL).lower()

# 备用请求头（同一 App 的不同渠道包），主用配置被拒时轮换
HEADER_PROFILES = [
    {'code': HDR_CODE, 'version': HDR_VERSION, 'packagename': HDR_PKG, 'ver': HDR_VER},
    {'code': 'GZ0055', 'version': '2604028', 'packagename': 'com.j72416e313.k5597a3177.r29942581220260512', 'ver': '3.0.4.7'},
]

LINE_NAME = '瓜子专线'

QUALITY_KEYS = ['3840', '2160', '1440', '1080', '720', '576', '480', '360', '240']

RSA_PRIVATE_PEM = """-----BEGIN RSA PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGAe6hKrWLi1zQmjTT1ozbE4QdFeJGNxubxld6GrFGximxfMsMB6BpJhpcTouAqywAFppiKetUBBbXwYsYU1wNr648XVmPmCMCy4rY8vdliFnbMUj086DU6Z+/oXBdWU3/b1G0DN3E9wULRSwcKZT3wj/cCI1vsCm3gj2R5SqkA9Y0CAwEAAQKBgAJH+4CxV0/zBVcLiBCHvSANm0l7HetybTh/j2p0Y1sTXro4ALwAaCTUeqdBjWiLSo9lNwDHFyq8zX90+gNxa7c5EqcWV9FmlVXr8VhfBzcZo1nXeNdXFT7tQ2yah/odtdcx+vRMSGJd1t/5k5bDd9wAvYdIDblMAg+wiKKZ5KcdAkEA1cCakEN4NexkF5tHPRrR6XOY/XHfkqXxEhMqmNbB9U34saTJnLWIHC8IXys6Qmzz30TtzCjuOqKRRy+FMM4TdwJBAJQZFPjsGC+RqcG5UvVMiMPhnwe/bXEehShK86yJK/g/UiKrO87h3aEu5gcJqBygTq3BBBoH2md3pr/W+hUMWBsCQQChfhTIrdDinKi6lRxrdBnn0Ohjg2cwuqK5zzU9p/N+S9x7Ck8wUI53DKm8jUJE8WAG7WLj/oCOWEh+ic6NIwTdAkEAj0X8nhx6AXsgCYRql1klbqtVmL8+95KZK7PnLWG/IfjQUy3pPGoSaZ7fdquG8bq8oyf5+dzjE/oTXcByS+6XRQJAP/5ciy1bL3NhUhsaOVy55MHXnPjdcTX0FaLi+ybXZIfIQ2P4rb19mVq1feMbCXhz+L1rG8oat5lYKfpe8k83ZA==
-----END RSA PRIVATE KEY-----"""

RSA_PUBLIC_PEM = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDUM5+/y8sPsWkd1/RQS64X259E
UwxFXFE5HlA65MqrxnPs0JqoSRojSDy5QhwvROlaD6TwRQHKMY2OAZ6SnQeUJsCh
TEFIR9qUkwrs3/MVUMxjsv6JS6Oe/juclyJGTgVmDhB55EafXsD0SQYVj/QXXsxR
6ewR5E2kL52yAAD4yQIDAQAB
-----END PUBLIC KEY-----"""

HMAC_KEY = b'd6fc3a4a06adbde89223bvefedc24fecde188aaa9161'
ANDROID_ID = '1a2b3c4d5e6f7g8h'

FILTERS = r"""{"1":[{"key":"sub","name":"类型","value":[{"n":"全部","v":"0"},{"n":"动作片","v":"动作"},{"n":"喜剧片","v":"喜剧"},{"n":"爱情片","v":"爱情"},{"n":"科幻片","v":"科幻"},{"n":"恐怖片","v":"恐怖"},{"n":"剧情片","v":"剧情"},{"n":"战争片","v":"战争"},{"n":"纪录片","v":"纪录"}]},{"key":"area","name":"地区","value":[{"n":"全部","v":"0"},{"n":"大陆","v":"大陆"},{"n":"香港","v":"香港"},{"n":"台湾","v":"台湾"},{"n":"美国","v":"美国"},{"n":"日本","v":"日本"},{"n":"韩国","v":"韩国"},{"n":"欧洲","v":"欧洲"}]},{"key":"year","name":"年份","value":[{"n":"全部","v":"0"},{"n":"2026","v":"2026"},{"n":"2025","v":"2025"},{"n":"2024","v":"2024"},{"n":"2023","v":"2023"},{"n":"2022","v":"2022"},{"n":"2021","v":"2021"},{"n":"2020","v":"2020"},{"n":"2019","v":"2019"},{"n":"2018","v":"2018"}]},{"key":"sort","name":"排序","value":[{"n":"最新","v":"d_id"},{"n":"最热","v":"hits"},{"n":"评分","v":"score"}]}],"2":[{"key":"sub","name":"类型","value":[{"n":"全部","v":"0"},{"n":"国产剧","v":"国产剧"},{"n":"港台剧","v":"港台剧"},{"n":"日韩剧","v":"日韩剧"},{"n":"欧美剧","v":"欧美剧"},{"n":"海外剧","v":"海外剧"}]},{"key":"area","name":"地区","value":[{"n":"全部","v":"0"},{"n":"内地","v":"内地"},{"n":"韩国","v":"韩国"},{"n":"香港","v":"香港"},{"n":"台湾","v":"台湾"},{"n":"日本","v":"日本"},{"n":"美国","v":"美国"},{"n":"泰国","v":"泰国"},{"n":"英国","v":"英国"}]},{"key":"year","name":"年份","value":[{"n":"全部","v":"0"},{"n":"2026","v":"2026"},{"n":"2025","v":"2025"},{"n":"2024","v":"2024"},{"n":"2023","v":"2023"},{"n":"2022","v":"2022"},{"n":"2021","v":"2021"},{"n":"2020","v":"2020"},{"n":"2019","v":"2019"},{"n":"2018","v":"2018"}]},{"key":"sort","name":"排序","value":[{"n":"最新","v":"d_id"},{"n":"最热","v":"hits"},{"n":"评分","v":"score"}]}],"3":[{"key":"area","name":"地区","value":[{"n":"全部","v":"0"},{"n":"内地","v":"内地"},{"n":"港台","v":"港台"},{"n":"日韩","v":"日韩"},{"n":"欧美","v":"欧美"}]},{"key":"year","name":"年份","value":[{"n":"全部","v":"0"},{"n":"2026","v":"2026"},{"n":"2025","v":"2025"},{"n":"2024","v":"2024"},{"n":"2023","v":"2023"},{"n":"2022","v":"2022"},{"n":"2021","v":"2021"},{"n":"2020","v":"2020"},{"n":"2019","v":"2019"},{"n":"2018","v":"2018"}]},{"key":"sort","name":"排序","value":[{"n":"最新","v":"d_id"},{"n":"最热","v":"hits"},{"n":"评分","v":"score"}]}],"4":[{"key":"area","name":"地区","value":[{"n":"全部","v":"0"},{"n":"国产","v":"国产"},{"n":"日本","v":"日本"},{"n":"欧美","v":"欧美"}]},{"key":"year","name":"年份","value":[{"n":"全部","v":"0"},{"n":"2026","v":"2026"},{"n":"2025","v":"2025"},{"n":"2024","v":"2024"},{"n":"2023","v":"2023"},{"n":"2022","v":"2022"},{"n":"2021","v":"2021"},{"n":"2020","v":"2020"},{"n":"2019","v":"2019"},{"n":"2018","v":"2018"},{"n":"2017","v":"2017"},{"n":"2016","v":"2016"}]},{"key":"sort","name":"排序","value":[{"n":"最新","v":"d_id"},{"n":"最热","v":"hits"},{"n":"评分","v":"score"}]}],"64":[{"key":"sort","name":"排序","value":[{"n":"最新","v":"d_id"},{"n":"最热","v":"hits"},{"n":"评分","v":"score"}]}]}"""

# ---------------------------------------------------------------- AES（纯标准库）
_SBOX_HEX = (
    '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16'
)
_SBOX = bytes.fromhex(_SBOX_HEX)
_INV_SBOX = bytearray(256)
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_INV_SBOX = bytes(_INV_SBOX)
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x1b) & 0xff
    return a


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


# 预计算 GF(2^8) 常用乘法表：AES 每轮只用到 2/3/9/11/13/14 这几个系数，
# 用查表替代逐位循环可大幅提速纯 Python 的 AES（解密大 JSON 时尤其明显）。
_MUL2 = bytes(_mul(i, 2) for i in range(256))
_MUL3 = bytes(_mul(i, 3) for i in range(256))
_MUL9 = bytes(_mul(i, 9) for i in range(256))
_MUL11 = bytes(_mul(i, 11) for i in range(256))
_MUL13 = bytes(_mul(i, 13) for i in range(256))
_MUL14 = bytes(_mul(i, 14) for i in range(256))


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [[key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]] for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _add_round_key(s, w, rnd):
    for c in range(4):
        k = w[rnd * 4 + c]
        for r in range(4):
            s[r][c] ^= k[r]


def _encrypt_block(block, w, nr):
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_round_key(s, w, 0)
    for rnd in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                s[r][c] = _SBOX[s[r][c]]
        for r in range(1, 4):
            s[r] = s[r][r:] + s[r][:r]
        if rnd != nr:
            for c in range(4):
                a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
                s[0][c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
                s[1][c] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
                s[2][c] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
                s[3][c] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
        _add_round_key(s, w, rnd)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _decrypt_block(block, w, nr):
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_round_key(s, w, nr)
    for rnd in range(nr - 1, -1, -1):
        for r in range(1, 4):
            s[r] = s[r][-r:] + s[r][:-r]
        for r in range(4):
            for c in range(4):
                s[r][c] = _INV_SBOX[s[r][c]]
        _add_round_key(s, w, rnd)
        if rnd != 0:
            for c in range(4):
                a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
                s[0][c] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
                s[1][c] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
                s[2][c] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
                s[3][c] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _pkcs7_pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def _pkcs7_unpad(data):
    if not data:
        return data
    n = data[-1]
    if n < 1 or n > 16 or len(data) < n:
        return data
    return data[:-n]


def aes_encrypt(raw, key, iv):
    w, nr = _expand_key(key)
    data = _pkcs7_pad(raw)
    out = b''
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(x ^ y for x, y in zip(data[i:i + 16], prev))
        prev = _encrypt_block(blk, w, nr)
        out += prev
    return out


def aes_decrypt(raw, key, iv):
    w, nr = _expand_key(key)
    out = b''
    prev = iv
    for i in range(0, len(raw) - len(raw) % 16, 16):
        blk = raw[i:i + 16]
        dec = _decrypt_block(blk, w, nr)
        out += bytes(x ^ y for x, y in zip(dec, prev))
        prev = blk
    return _pkcs7_unpad(out)


# ---------------------------------------------------------------- RSA（纯标准库）
def _der_read(b, i):
    tag = b[i]
    i += 1
    ln = b[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(b[i:i + n], 'big')
        i += n
    return tag, b[i:i + ln], i + ln


def _pem_body(pem):
    out = []
    for line in pem.strip().splitlines():
        line = line.strip()
        if line.startswith('-----'):
            continue
        out.append(line)
    return base64.b64decode(''.join(out))


def _parse_private(pem):
    der = _pem_body(pem)
    _, seq, _ = _der_read(der, 0)
    i = 0
    _, _ver, i = _der_read(seq, i)
    tag2, _v2, i2 = _der_read(seq, i)
    if tag2 == 0x02:
        pkcs1 = seq
    else:
        _, octets, i = _der_read(seq, i2)
        _, pkcs1, _ = _der_read(octets, 0)
    j = 0
    _, _v, j = _der_read(pkcs1, j)
    _, n, j = _der_read(pkcs1, j)
    _, e, j = _der_read(pkcs1, j)
    _, d, j = _der_read(pkcs1, j)
    return int.from_bytes(n, 'big'), int.from_bytes(e, 'big'), int.from_bytes(d, 'big')


def _parse_public(pem):
    der = _pem_body(pem)
    _, spki, _ = _der_read(der, 0)
    i = 0
    _, _alg, i = _der_read(spki, i)
    _, bits, i = _der_read(spki, i)
    if bits and bits[0] == 0:
        bits = bits[1:]
    _, rs, _ = _der_read(bits, 0)
    j = 0
    _, n, j = _der_read(rs, j)
    _, e, j = _der_read(rs, j)
    return int.from_bytes(n, 'big'), int.from_bytes(e, 'big')


_RSA_PRIV = None
_RSA_PUB = None


def rsa_private():
    global _RSA_PRIV
    if _RSA_PRIV is None:
        _RSA_PRIV = _parse_private(RSA_PRIVATE_PEM)
    return _RSA_PRIV


def rsa_public():
    global _RSA_PUB
    if _RSA_PUB is None:
        _RSA_PUB = _parse_public(RSA_PUBLIC_PEM)
    return _RSA_PUB


def rsa_encrypt_b64(msg):
    n, e = rsa_public()
    k = (n.bit_length() + 7) // 8
    ps = bytearray()
    while len(ps) < k - 3 - len(msg):
        b = random.randint(1, 255)
        ps.append(b)
    eb = b'\x00\x02' + bytes(ps) + b'\x00' + msg
    return base64.b64encode(pow(int.from_bytes(eb, 'big'), e, n).to_bytes(k, 'big')).decode()


def rsa_decrypt_b64(s):
    n, _e, d = rsa_private()
    k = (n.bit_length() + 7) // 8
    c = base64.b64decode(s)
    em = pow(int.from_bytes(c, 'big'), d, n).to_bytes(k, 'big')
    if em[0] != 0 or em[1] != 2:
        raise ValueError('RSA 解密填充异常')
    idx = em.find(b'\x00', 2)
    return em[idx + 1:]


# ---------------------------------------------------------------- 工具
def java_hash(s):
    h = 0
    for ch in s:
        h = (31 * h + ord(ch)) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def int4(v):
    v = v & 0xFFFFFFFF
    if v >= 0x80000000:
        v -= 0x100000000
    return struct.pack('>i', v)


def rand16():
    return ''.join(random.choice(RAND_CHARS) for _ in range(16))


def md5_upper(s):
    return hashlib.md5(s.encode('utf-8')).hexdigest().upper()


def hex_upper(b):
    return ''.join('%02X' % x for x in b)


def qnum(k):
    """清晰度键 -> 像素高度（2160/1080/720...），无法识别返回 0。"""
    s = str(k).strip().lower()
    m = re.search(r'(\d{5})', s)
    if m:
        return int(m.group(1)) // 2 if len(m.group(1)) == 5 else int(m.group(1))
    m = re.search(r'(\d{3,4})', s)
    if m:
        return int(m.group(1))
    if s in ('4k', 'uhd', '2160p', '原画'):
        return 2160
    if s in ('8k',):
        return 4320
    return 0


def qlabel(n):
    if n >= 2160:
        return '4K'
    if n >= 1440:
        return '2K'
    if n >= 1080:
        return '1080P'
    if n >= 720:
        return '720P'
    if n >= 480:
        return '480P'
    if n > 0:
        return '%dP' % n
    return ''


def sanitize(name):
    s = str(name or '').replace('$', ' ').replace('#', ' ').replace('|', ' ')
    return s.strip()


class Spider(_BaseSpider):
    name = '瓜子'

    def __init__(self):
        self.host = DOMAINS[0]
        self.domains = list(DOMAINS)
        self.token = ''
        self.token_id = ''
        self.play_ref = ''
        self.play_key = ''
        self.inited = False
        self._relogin = False
        self._profile_idx = 0
        self.debug = []
        self._vid_lines = {}
        self._tid_memo = {}
        self._url_cache = {}
        self._probe_cache = {}
        self._nav_cache = None
        self._fast_host = ''

    # ------------------------------------------------------------ 生命周期
    def getName(self):
        return self.name

    def getDependence(self):
        return []

    def isVideoFormat(self, url):
        return False

    def manualVideoCheck(self):
        return False

    def localProxy(self, param):
        return None

    def setExtendInfo(self, extend):
        try:
            self._init_impl(extend)
        except Exception as e:
            self.debug.append('setExtendInfo:' + str(e))
        return None

    def init(self, extend=''):
        self._init_impl(extend)

    def _init_impl(self, extend):
        global DNS_ENABLED
        if extend:
            try:
                ext = json.loads(extend) if isinstance(extend, str) else extend
                sites = str(ext.get('sites', '') or '')
                if sites:
                    arr = [x.strip().rstrip('/') for x in sites.split(',') if x.strip()]
                    if arr:
                        self.domains = arr
                pk = ext.get('playKey') or ext.get('play_key') or ''
                if pk:
                    self.play_key = str(pk)
                pr = ext.get('playRef') or ext.get('play_ref') or ''
                if pr:
                    self.play_ref = str(pr)
                # dnsMode=system 可关闭强制公共DNS，回到系统DNS（用于对照排查）
                dm = str(ext.get('dnsMode', '') or '').lower()
                if dm in ('system', 'off', '0', 'false'):
                    DNS_ENABLED = False
            except Exception as e:
                self.debug.append('ext:' + str(e))
        _reg_force_hosts(self.domains)
        self.host = self.domains[0]
        if self.inited:
            return
        try:
            if self.token:
                r = self._req('/App/Authentication/Authenticator/refresh', {})
                if int(r.get('code', 0) or 0) == 200:
                    d = self._decrypt(r)
                    if d.get('token'):
                        self.token = d.get('token')
            else:
                self._sign()
            r = self._query('/App/UserInfo/getUserInfo', {})
            if isinstance(r, dict):
                if r.get('playRef'):
                    self.play_ref = str(r.get('playRef'))
                # App 会把 playKey 拼到 index.m3u8 末尾，缺失时 CDN 会拒绝请求
                if r.get('playKey'):
                    self.play_key = str(r.get('playKey'))
            self.inited = True
        except Exception as e:
            self.debug.append('init:' + str(e))
        if DNS_LOG:
            self.debug.append('dns: ' + DNS_LOG[-1])

    def _sign(self):
        """登录；主用渠道包被拒时轮换备用请求头配置。"""
        last = None
        for idx in range(len(HEADER_PROFILES)):
            self._profile_idx = idx
            try:
                self._sign_once()
                return
            except Exception as e:
                last = e
                self.debug.append('sign%d:%s' % (idx, e))
        raise last if last else ValueError('登录失败')

    def _sign_once(self):
            new_key = hashlib.sha1(str(uuid.uuid4()).encode('utf-8')).hexdigest().upper()
            buf = b''
            buf += int4(int(time.time()))
            buf += int4(random.randint(-2147483648, 2147483647))
            buf += bytes([3])
            buf += bytes([0])
            buf += int4(java_hash(ANDROID_ID))
            mac = hmac.new(HMAC_KEY, buf, hashlib.sha1).digest()
            buf += int4(java_hash(base64.b64encode(mac).decode()))
            old_key = base64.b64encode(buf).decode()
            params = {'new_key': new_key, 'old_key': old_key}
            r = self._req('/App/Authentication/Device/signIn', params)
            code = int(r.get('code', 0) or 0)
            if code == 403:
                params['recommend_id'] = ''
                r = self._req('/App/Authentication/Device/signUp', params)
                code = int(r.get('code', 0) or 0)
            if code == 200:
                d = self._decrypt(r)
                self.token = d.get('token', '') or ''
                self.token_id = d.get('app_user_id', '') or ''
            else:
                raise ValueError('登录失败 code=%s msg=%s' % (code, r.get('msg', '')))

    # ------------------------------------------------------------ 网络与加解密
    def _headers(self):
        prof = HEADER_PROFILES[self._profile_idx % len(HEADER_PROFILES)]
        return {
            'lang': 'zh_cn',
            'User-Agent': HDR_UA,
            'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
            'code': prof['code'],
            'version': prof['version'],
            'packagename': prof['packagename'],
            'ver': prof['ver'],
            'api-ver': prof['ver'],
            'referer': self.host,
        }

    def _req(self, path, params):
        key = rand16()
        iv = rand16()
        body = json.dumps(params, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        request_key = hex_upper(aes_encrypt(body, key.encode(), iv.encode()))
        keys = rsa_encrypt_b64(json.dumps({'key': key, 'iv': iv}, separators=(',', ':')).encode('utf-8'))
        form = [
            ('token_id', self.token_id),
            ('token', self.token),
            ('phone_type', '1'),
            ('request_key', request_key),
            ('app_id', '1'),
            ('time', str(int(time.time()))),
            ('keys', keys),
        ]
        sign_src = ','.join([k + '=' + v for k, v in form]) + SIGN_SALT
        form.append(('signature', md5_upper(sign_src)))
        form.append(('phone_model', PHONE_MODEL))
        form.append(('ad_version', '1'))
        data = urllib.parse.urlencode(form).encode('utf-8')
        # 命中过最快的域名优先，减少每次都从头碰运气的等待
        hosts = list(self.domains)
        if self._fast_host in hosts:
            hosts.remove(self._fast_host)
            hosts.insert(0, self._fast_host)

        result = {}
        if not REQ_CONCURRENT or len(hosts) == 1:
            for host in hosts:
                try:
                    txt, ok_host = self._fetch_api(host, path, data)
                    self.host = ok_host
                    self._fast_host = ok_host
                    return json.loads(txt)
                except Exception as e:
                    result['err'] = e
                    continue
        else:
            import threading
            done = threading.Event()
            counter = {'n': 0}
            lock = threading.Lock()

            def worker(h):
                if done.is_set():
                    return
                try:
                    txt, ok_host = self._fetch_api(h, path, data)
                    if not done.is_set():
                        result['ok'] = (txt, ok_host)
                        done.set()
                except Exception as e:
                    result['err'] = e
                finally:
                    with lock:
                        counter['n'] += 1
                        if counter['n'] >= len(hosts):
                            done.set()   # 全部失败，立即唤醒不必等满超时

            threads = [threading.Thread(target=worker, args=(h,), daemon=True) for h in hosts]
            for t in threads:
                t.start()
            done.wait(REQ_TIMEOUT + 5)
            if 'ok' in result:
                txt, ok_host = result['ok']
                self.host = ok_host
                self._fast_host = ok_host
                return json.loads(txt)
        raise ValueError('请求失败: %s (%s)' % (path, result.get('err')))

    def _fetch_api(self, host, path, data):
        """向单个域名发起一次 API 请求，返回 (文本, host)。"""
        url = host.rstrip('/') + path
        hdrs = self._headers()
        hdrs['referer'] = host
        req = urllib.request.Request(url, data=data, headers=hdrs, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=REQ_TIMEOUT) as resp:
                raw = resp.read()
                enc = resp.headers.get('Content-Encoding') or ''
        except urllib.error.HTTPError as he:
            raw = he.read()
            enc = he.headers.get('Content-Encoding') or ''
        if enc == 'gzip' or raw[:2] == b'\x1f\x8b':
            try:
                raw = gzip.decompress(raw)
            except Exception:
                pass
        return raw.decode('utf-8', 'ignore'), host

    def _decrypt(self, obj):
        data = obj.get('data') or {}
        rk = data.get('response_key') or ''
        keys = data.get('keys') or ''
        info = json.loads(rsa_decrypt_b64(keys).decode('utf-8'))
        key = str(info.get('key', '')).encode('utf-8')
        iv = str(info.get('iv', '')).encode('utf-8')
        plain = aes_decrypt(bytes.fromhex(rk), key, iv)
        return json.loads(plain.decode('utf-8', 'ignore'))

    def _query(self, path, params):
        r = self._req(path, params)
        code = int(r.get('code', 0) or 0)
        if code in (401, 403) and not self._relogin:
            self._relogin = True
            try:
                self.token = ''
                self.token_id = ''
                self._sign()
                r = self._req(path, params)
                code = int(r.get('code', 0) or 0)
            except Exception:
                pass
        if code != 200:
            raise ValueError('接口返回 code=%s msg=%s' % (code, r.get('msg', '')))
        return self._decrypt(r)

    # ------------------------------------------------------------ 列表解析
    @staticmethod
    def _pick(d, keys):
        for k in keys:
            v = d.get(k)
            if isinstance(v, (str, int, float)) and str(v).strip():
                return str(v).strip()
        return ''

    def _img(self, pic):
        p = str(pic or '').strip().replace('\\/', '/').replace('\\', '')
        if not p:
            return ''
        if p.startswith('//'):
            p = 'https:' + p
        elif p.startswith('/'):
            p = self.host.rstrip('/') + p
        elif not p.lower().startswith('http'):
            p = self.host.rstrip('/') + '/' + p.lstrip('/')
        if 'User-Agent=' in p:
            return p
        return p + IMG_UA

    @staticmethod
    def _iter_items(obj):
        """递归定位条目数组：元素同时含 id 与名称字段的字典列表。"""
        found = []

        def walk(o):
            if isinstance(o, dict):
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                if o and all(isinstance(x, dict) for x in o[:3]):
                    first = o[0]
                    has_id = any(first.get(k) for k in ('vod_id', 'c_id', 'id', 'vid'))
                    has_name = any(first.get(k) for k in ('vod_name', 'c_name', 'name', 'title'))
                    if has_id and has_name:
                        found.append(o)
                        return
                for v in o:
                    walk(v)

        walk(obj)
        return found

    def _vod_list(self, obj):
        out = []
        seen = set()
        for arr in self._iter_items(obj):
            for it in arr:
                if not isinstance(it, dict):
                    continue
                vid = self._pick(it, ('vod_id', 'c_id', 'id', 'vid'))
                name = self._pick(it, ('vod_name', 'c_name', 'name', 'title', 'vod_title'))
                if not vid and not name:
                    continue
                key = vid or name
                if key in seen:
                    continue
                seen.add(key)
                pic = self._pick(it, ('vod_pic', 'c_pic', 'pic', 'vod_pic_thumb', 'img', 'cover', 'vod_pic_slide'))
                remark = self._pick(it, ('new_continue', 'vod_remarks', 'note', 'state', 'remark', 'serial'))
                if not remark:
                    sc = self._pick(it, ('vod_scroe', 'vod_score', 'score', 'douban_score', 'vod_douban_score'))
                    if sc:
                        remark = '评分:' + sc
                out.append({'vod_id': vid, 'vod_name': name, 'vod_pic': self._img(pic), 'vod_remarks': remark})
        return out

    # ------------------------------------------------------------ 导航/筛选
    def _load_nav(self):
        """读取 App 的导航与筛选配置，保持分类/筛选与 App 完全一致。"""
        if self._nav_cache is not None:
            return self._nav_cache
        classes = []
        filters = {}
        for path in ['/App/Resource/Config/getVodNav', '/App/Resource/Config/getNav']:
            try:
                obj = self._query(path, {})
            except Exception as e:
                self.debug.append('nav:' + str(e))
                continue
            c, f = self._parse_nav(obj)
            if c:
                classes, filters = c, f
                break
        if not classes:
            return None
        self._nav_cache = (classes, filters)
        return self._nav_cache

    def _parse_nav(self, obj):
        classes = []
        filters = {}

        def dicts(o):
            if isinstance(o, dict):
                yield o
                for v in o.values():
                    for x in dicts(v):
                        yield x
            elif isinstance(o, list):
                for v in o:
                    for x in dicts(v):
                        yield x

        def flatten(o):
            if isinstance(o, dict):
                for v in o.values():
                    for x in flatten(v):
                        yield x
            elif isinstance(o, list):
                for v in o:
                    if isinstance(v, dict):
                        yield v
                    else:
                        for x in flatten(v):
                            yield x

        for it in flatten(obj):
            tid = it.get('type_id') or it.get('tid') or it.get('nav_id')
            tname = it.get('type_name') or it.get('nav_name') or it.get('name')
            if tid is None or not tname:
                continue
            if not str(tid).isdigit():
                continue
            cid = str(tid)
            groups = it.get('filter') or it.get('filters') or it.get('extend') or it.get('nav') or []
            items = []
            if isinstance(groups, list):
                for g in groups:
                    if not isinstance(g, dict):
                        continue
                    key = g.get('key') or g.get('k')
                    vals = g.get('value') or g.get('values') or g.get('list')
                    if not key or not isinstance(vals, list):
                        continue
                    arr = []
                    for v in vals:
                        if not isinstance(v, dict):
                            continue
                        n = v.get('n') or v.get('name') or v.get('show_name')
                        val = v.get('v')
                        if val is None:
                            val = v.get('value')
                        if n is None or val is None:
                            continue
                        arr.append({'n': str(n), 'v': str(val)})
                    if arr:
                        items.append({'key': str(key), 'name': str(g.get('name') or key), 'value': arr})
            if items:
                filters[cid] = items
            classes.append({'type_id': cid, 'type_name': str(tname)})
        # 去重
        seen = set()
        uniq = []
        for c in classes:
            if c['type_id'] in seen:
                continue
            seen.add(c['type_id'])
            uniq.append(c)
        if len(uniq) < 2:
            return [], {}
        return uniq, filters

    # ------------------------------------------------------------ 线路与剧集
    def _lines(self, vid):
        """按 App 的线路结构返回 [{name, cid, eps:[{name, cands:[(q,param)]}]}]。"""
        if vid in self._vid_lines:
            return self._vid_lines[vid]
        groups = []

        # 1) 播放详情接口：一次给出全部线路
        for path in ['/App/Resource/Vod/vurlDetail']:
            try:
                obj = self._query(path, {
                    'vod_id': vid,
                    'token_id': self.token_id,
                    'token': self.token,
                    'mobile_time': str(int(time.time())),
                })
                groups = self._parse_groups(obj)
            except Exception as e:
                self.debug.append('vd:' + str(e))
            if groups:
                break

        # 2) 线路接口逐条枚举（与 App 一致的 vurl_cloud_id 维度）
        if not groups:
            empties = 0
            for cid in range(1, 9):
                try:
                    obj = self._query('/App/Resource/Vurl/show', {'vurl_cloud_id': str(cid), 'vod_d_id': vid})
                except Exception as e:
                    self.debug.append('vs%d:%s' % (cid, e))
                    empties += 1
                    if empties >= 3:
                        break
                    continue
                g = self._parse_groups(obj)
                if not g:
                    empties += 1
                    if empties >= 3:
                        break
                    continue
                empties = 0
                for it in g:
                    it['cid'] = cid
                    if not it.get('name'):
                        it['name'] = '线路%d' % cid
                groups.extend(g)

        # 去重（同一批剧集参数视为同一线路）
        seen = set()
        out = []
        for g in groups:
            eps = g.get('eps') or []
            if not eps:
                continue
            sig = hashlib.md5(('|'.join('#'.join('%s:%s' % (q, p) for q, p in e['cands']) for e in eps)).encode('utf-8')).hexdigest()
            if sig in seen:
                continue
            seen.add(sig)
            name = sanitize(g.get('name') or ('线路%d' % (len(out) + 1)))
            out.append({'name': name, 'cid': g.get('cid'), 'eps': eps})
        for i, g in enumerate(out):
            g['name'] = LINE_NAME if i == 0 else '%s%d' % (LINE_NAME, i + 1)
        self._vid_lines[vid] = out
        return out

    def _parse_groups(self, obj):
        """容错解析：识别含 play 清晰度表的剧集，并归入所属线路。"""
        groups = []

        def cands_of(play):
            cands = []
            if not isinstance(play, dict):
                return cands
            for k, v in play.items():
                p = ''
                if isinstance(v, dict):
                    p = str(v.get('param', '') or v.get('url', '') or '')
                elif isinstance(v, str):
                    p = v
                if not p:
                    continue
                q = qnum(k)
                if q <= 0:
                    cands.append((0, p))
                    continue
                cands.append((q, p))
            cands.sort(key=lambda x: -x[0])
            return cands

        def walk(o, ctx):
            if isinstance(o, dict):
                play = o.get('play')
                cands = cands_of(play)
                if cands:
                    title = o.get('title') or o.get('name') or o.get('vod_name') or o.get('episode') or ''
                    groups.append({
                        'name': ctx.get('name') or '',
                        'cid': ctx.get('cid'),
                        'eps': [{'name': str(title), 'cands': cands}],
                    })
                    return
                nctx = dict(ctx)
                for k in ('name', 'cloud_name', 'vurl_cloud_name', 'vurl_name', 'source_name', 'title'):
                    if isinstance(o.get(k), str) and o.get(k):
                        nctx['name'] = o.get(k)
                        break
                if o.get('vurl_cloud_id') is not None:
                    nctx['cid'] = o.get('vurl_cloud_id')
                for v in o.values():
                    walk(v, nctx)
            elif isinstance(o, list):
                for v in o:
                    walk(v, ctx)

        walk(obj, {})
        # 同一线路的剧集合并
        merged = {}
        order = []
        for g in groups:
            key = g.get('cid') if g.get('cid') is not None else (g.get('name') or '')
            if key not in merged:
                merged[key] = {'name': g.get('name') or '', 'cid': g.get('cid'), 'eps': []}
                order.append(key)
            merged[key]['eps'].extend(g['eps'])
        return [merged[k] for k in order]

    # ------------------------------------------------------------ 接口
    def homeContent(self, filter=False):
        try:
            if not self.inited:
                self.init('')
            nav = self._load_nav()
            if nav:
                cls, filters = nav
            else:
                cls = [
                    {'type_id': '1', 'type_name': '电影'},
                    {'type_id': '2', 'type_name': '剧集'},
                    {'type_id': '3', 'type_name': '综艺'},
                    {'type_id': '4', 'type_name': '动漫'},
                    {'type_id': '64', 'type_name': '短剧'},
                ]
                filters = json.loads(FILTERS)
            ret = {'class': cls}
            if filter:
                base = json.loads(FILTERS)
                if filters:
                    for k, v in base.items():
                        filters.setdefault(k, v)
                ret['filters'] = filters or base
            return ret
        except Exception as e:
            self.debug.append('home:' + str(e))
            cls = [
                {'type_id': '1', 'type_name': '电影'},
                {'type_id': '2', 'type_name': '剧集'},
                {'type_id': '3', 'type_name': '综艺'},
                {'type_id': '4', 'type_name': '动漫'},
                {'type_id': '64', 'type_name': '短剧'},
            ]
            ret = {'class': cls}
            if filter:
                ret['filters'] = json.loads(FILTERS)
            return ret

    def homeVideoContent(self):
        try:
            obj = self._query('/App/IndexList/choiceList', {'pid': '1'})
            return {'list': self._vod_list(obj)}
        except Exception as e:
            self.debug.append('hv:' + str(e))
            return {'list': []}

    def _cat_params(self, tid, pg, ext, style):
        filt = {
            'area': str(ext.get('area', '0') or '0'),
            'year': str(ext.get('year', '0') or '0'),
            'sort': str(ext.get('sort', 'd_id') or 'd_id'),
            'sub': str(ext.get('sub', '0') or '0'),
        }
        if style == 'type_id':
            p = {'type_id': str(tid), 'page': str(pg), 'pageSize': '30'}
        elif style == 'page0':
            p = {'tid': str(tid), 'page': str(max(pg - 1, 0)), 'pageSize': '30'}
        elif style == 'nofilter':
            p = {'tid': str(tid), 'page': str(pg), 'pageSize': '30'}
            filt = {'sort': filt['sort']}
        else:
            p = {'tid': str(tid), 'page': str(pg), 'pageSize': '30'}
        p.update(filt)
        return p

    def categoryContent(self, tid, pg, filter, extend):
        ext = extend or {}
        tid = str(tid)
        try:
            page = int(pg)
        except Exception:
            page = 1
        paths = ['/App/IndexList/indexList']
        if tid == '64':
            paths = ['/App/Resource/ShortDramaChannel/showList', '/App/Resource/Vod/microVodList'] + paths
        styles = ['tid', 'type_id', 'page0', 'nofilter']
        plans = []
        memo = self._tid_memo.get(tid)
        if memo:
            plans.append(memo)
        for pth in paths:
            for st in styles:
                plans.append((pth, st))
        done = set()
        tries = 0
        for path, style in plans:
            if (path, style) in done:
                continue
            done.add((path, style))
            if tries >= 6:
                break
            tries += 1
            try:
                obj = self._query(path, self._cat_params(tid, page, ext, style))
            except Exception as e:
                self.debug.append('cat:%s/%s:%s' % (path, style, e))
                continue
            vids = self._vod_list(obj)
            if vids:
                self._tid_memo[tid] = (path, style)
                return {'list': vids, 'page': page, 'pagecount': 9999, 'limit': 30, 'total': 999999}
        return {'list': [], 'page': page, 'pagecount': 0, 'limit': 30, 'total': 0}

    def detailContent(self, ids):
        vid = ids[0] if isinstance(ids, (list, tuple)) else str(ids)
        r1 = {}
        try:
            r1 = self._query('/App/IndexPlay/playInfo', {
                'token_id': self.token_id,
                'vod_id': vid,
                'mobile_time': str(int(time.time())),
                'token': self.token,
            })
        except Exception as e:
            self.debug.append('pi:' + str(e))
        info = r1.get('vodInfo') or {}
        if not info and isinstance(r1.get('list'), list) and r1['list']:
            info = r1['list'][0] or {}

        lines = self._lines(vid)

        play_from = []
        play_url = []
        for ln in lines:
            eps = []
            for i, ep in enumerate(ln['eps']):
                best = ep['cands'][0][0] if ep['cands'] else 0
                tag = qlabel(best)
                title = sanitize(ep.get('name')) or ('第%d集' % (i + 1))
                if tag:
                    title = title + ' [' + tag + ']'
                payload = {
                    'v': 2,
                    'vid': vid,
                    'q': best,
                    'n': sanitize(ep.get('name')),
                    'i': i,
                    'c': [[str(q), p] for q, p in ep['cands']],
                }
                b64 = base64.b64encode(json.dumps(payload, separators=(',', ':')).encode('utf-8')).decode()
                eps.append(title + '$' + b64)
            if eps:
                play_from.append(ln['name'])
                play_url.append('#'.join(eps))

        # 兜底：接口结构异常时仍给出原始可播源
        if not play_url:
            try:
                obj = self._query('/App/Resource/Vurl/show', {'vurl_cloud_id': '2', 'vod_d_id': vid})
                g = self._parse_groups(obj)
                if g:
                    eps = []
                    for i, ep in enumerate(g[0]['eps']):
                        payload = {'v': 2, 'vid': vid, 'q': ep['cands'][0][0] if ep['cands'] else 0,
                                   'c': [[str(q), p] for q, p in ep['cands']]}
                        b64 = base64.b64encode(json.dumps(payload, separators=(',', ':')).encode('utf-8')).decode()
                        eps.append((sanitize(ep.get('name')) or ('第%d集' % (i + 1))) + '$' + b64)
                    play_from.append(LINE_NAME)
                    play_url.append('#'.join(eps))
            except Exception as e:
                self.debug.append('fb:' + str(e))

        pic = str(info.get('vod_pic', '') or '')
        if pic:
            pic = pic + IMG_UA
        vod = {
            'vod_id': vid,
            'vod_name': str(info.get('vod_name', '') or ''),
            'vod_pic': pic,
            'vod_content': str(info.get('vod_use_content', '') or info.get('vod_content', '') or ''),
            'vod_area': str(info.get('vod_area', '') or ''),
            'vod_actor': str(info.get('vod_actor', '') or ''),
            'vod_director': str(info.get('vod_director', '') or ''),
            'vod_remarks': str(info.get('new_continue', '') or ''),
            'vod_year': str(info.get('vod_addtime', '') or ''),
            'vod_play_from': '$$$'.join(play_from) if play_from else LINE_NAME,
            'vod_play_url': '$$$'.join(play_url),
        }
        return {'list': [vod]}

    def searchContent(self, key, quick=False, pg='1'):
        obj = self._query('/App/Index/findMoreVod', {'keywords': key, 'order_val': '1'})
        return {'list': self._vod_list(obj), 'page': 1, 'pagecount': 1}

    def searchContentPage(self, key, quick, pg='1'):
        return self.searchContent(key, quick, pg)

    # ------------------------------------------------------------ 播放
    def _resolve(self, param):
        if param in self._url_cache:
            return self._url_cache[param]
        params = {}
        for kv in str(param).split('&'):
            part = kv.split('=')
            if len(part) == 2:
                k = part[0]
                if k == 'vod_d_id':
                    k = 'vod_id'
                params[k] = part[1]
        obj = self._query('/App/Resource/VurlDetail/showOne', params)
        url = str(obj.get('url', '') or obj.get('play_url', '') or '')
        if url:
            # 对齐 App 的 Lrg/i0.a()：把 playKey 拼到 index.m3u8 末尾
            if self.play_key and url.endswith('index.m3u8') and self.play_key not in url:
                sep = '&' if '?' in url else '?'
                url = url + sep + self.play_key
            self._url_cache[param] = url
        return url

    def _fetch_head(self, url, timeout=None, limit=8192):
        timeout = PROBE_TIMEOUT if timeout is None else timeout
        key = ('raw', url)
        if key in self._probe_cache:
            return self._probe_cache[key]
        # 对齐 App 行为：小写 referer = playRef
        hdrs = {
            'User-Agent': 'Lavf/57.83.100',
            'referer': self.play_ref or self.host,
            'Referer': self.play_ref or self.host,
            'Accept': '*/*',
        }
        res = None
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                res = resp.read(limit)
        except Exception:
            try:
                req = urllib.request.Request(url, headers=dict(hdrs, Range='bytes=0-8191'))
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    res = resp.read(8192)
            except Exception:
                res = None
        self._probe_cache[key] = res
        return res

    def _probe(self, url):
        """探测直链：master 返回声明分辨率，media/文件返回 None（按标签采信）。"""
        data = self._fetch_head(url)
        if data is None:
            return None
        text = data.decode('utf-8', 'ignore').lstrip('\ufeff \r\n\t')
        if text.startswith('#EXTM3U'):
            heights = [int(m.group(2)) for m in re.finditer(r'RESOLUTION=(\d+)x(\d+)', text)]
            if heights:
                return {'kind': 'master', 'height': max(heights)}
            return {'kind': 'media', 'height': None}
        return {'kind': 'file', 'height': None}

    def _rank(self, q, pr):
        """3=已核实 4K；2=标签 4K（无分辨率声明，如单码率 media/直链）；1=其它。"""
        h = pr.get('height')
        if h is not None:
            if q >= 2160 and h < 2160:
                return 0
            if h >= 2160:
                return 3
        if q >= 2160:
            return 2
        return 1

    def _best_from(self, cands, limit=5):
        best = None
        tried = 0
        for q, param in cands:
            if tried >= limit:
                break
            tried += 1
            try:
                url = self._resolve(param)
            except Exception as e:
                self.debug.append('rs:' + str(e))
                continue
            if not url:
                continue
            pr = self._probe(url)
            if pr is None:
                continue
            r = self._rank(q, pr)
            if r <= 0:
                continue
            if best is None or r > best[0]:
                best = (r, url)
            if r == 3:
                break
        return best

    def playerContent(self, flag, pid, vipFlags=None):
        payload = {}
        cands = []
        try:
            payload = json.loads(base64.b64decode(pid).decode('utf-8', 'ignore'))
            if isinstance(payload, dict) and payload.get('c'):
                for q, p in payload['c']:
                    try:
                        cands.append((int(q), p))
                    except Exception:
                        pass
            else:
                payload = {}
        except Exception:
            payload = {}
        if not cands:
            cands = [(0, base64.b64decode(pid).decode('utf-8', 'ignore'))]
        cands.sort(key=lambda x: -x[0])

        header = {
            'User-Agent': 'Lavf/57.83.100',
            'referer': self.play_ref or self.host,
            'Referer': self.play_ref or self.host,
        }
        best = self._best_from(cands)

        # 本线路全部失效时，按 App 的线路切换逻辑自动换线路
        if not best and payload.get('vid'):
            try:
                lines = self._lines(payload['vid'])
            except Exception:
                lines = []
            name = str(payload.get('n') or '')
            idx = payload.get('i')
            for ln in lines:
                if ln.get('name') == flag:
                    continue
                ep = None
                if name:
                    for e in ln['eps']:
                        if sanitize(e.get('name')) == sanitize(name):
                            ep = e
                            break
                if ep is None and isinstance(idx, int) and 0 <= idx < len(ln['eps']):
                    ep = ln['eps'][idx]
                if not ep:
                    continue
                best = self._best_from(ep['cands'][:4], limit=4)
                if best:
                    break

        if best:
            url = self._finalize_url(best[1])
            return {'parse': 0, 'jx': 0, 'playUrl': '', 'url': url, 'header': header}
        # 校验全部失败时仍返回首选直链，交由播放器尝试
        try:
            url = self._resolve(cands[0][1])
            if url:
                url = self._finalize_url(url)
                return {'parse': 0, 'jx': 0, 'playUrl': '', 'url': url, 'header': header}
        except Exception:
            pass
        return {'parse': 0, 'jx': 0, 'playUrl': '', 'url': '', 'header': header}

    def _finalize_url(self, url):
        """对齐 App 的 Lrg/i0.b()：外层清单可能内含真正的 index.m3u8 子地址。"""
        if not url or '.m3u8' not in url:
            return url
        try:
            # 复用 _probe 阶段已抓取的缓存，避免对同一 m3u8 重复请求
            data = self._fetch_head(url, limit=8192)
        except Exception:
            return url
        if not data:
            return url
        text = data.decode('utf-8', 'ignore')
        if not text.lstrip('\ufeff \r\n\t').startswith('#EXTM3U'):
            return url
        # 若清单里引用了绝对子地址，优先取分辨率最高者
        subs = [m for m in re.findall(r'https?://[^\s"\']+\.m3u8[^\s"\']*', text)]
        if subs:
            return subs[-1]
        # 相对路径子地址：基于当前清单目录拼接
        rels = [m for m in re.findall(r'^[^#\s][^\s"\']+\.m3u8[^\s"\']*', text, re.M)]
        if rels:
            base = url.rsplit('/', 1)[0] + '/'
            cand = rels[-1]
            if not cand.startswith('http'):
                cand = urllib.parse.urljoin(base, cand)
            return cand
        return url