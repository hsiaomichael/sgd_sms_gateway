
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Diameter SGd server / simulator with:
- CER/CEA, OFR/OFA, TFR/TFA handling
- DWR/DWA handled silently unless there is an error
- MO SMS submission over SGd using OFR
- GSM 7-bit default alphabet support (single-part and multipart)
- UCS2 support (single-part and multipart)
- AUTO encoding detection (GSM7 if fully representable in GSM 7-bit, else UCS2)
- INI-driven configuration for identity, network, SGd defaults, and SMS behavior
- TON.NPI.MSISDN address support for CLI/config address fields

Notes:
- This remains a simulator / interoperability helper, not a full SMSC.
- Python 3.6 compatible.
- Configuration is intentionally loaded from SgdSmsGateway.ini; configurable runtime defaults are not hardcoded in AppConfig.
"""
import configparser
import itertools
import os
import re
import socket
import struct
import sys
import threading
import time
from collections import defaultdict, deque

# =========================
# Diameter constants
# =========================
DIAMETER_VERSION = 1
CMD_CER = 257
CMD_DWR = 280
CMD_OFR = 8388645
CMD_TFR = 8388646
APPID_BASE = 0
APPID_SGD = 16777313
VENDOR_3GPP = 10415
FLAG_REQUEST = 0x80
FLAG_ANSWER = 0x00

# Base AVPs
AVP_USER_NAME = 1
AVP_HOST_IP_ADDRESS = 257
AVP_VENDOR_SPECIFIC_APP_ID = 260
AVP_VENDOR_ID = 266
AVP_RESULT_CODE = 268
AVP_PRODUCT_NAME = 269
AVP_SESSION_ID = 263
AVP_ORIGIN_HOST = 264
AVP_SUPPORTED_VENDOR_ID = 265
AVP_ORIGIN_REALM = 296
AVP_AUTH_APPLICATION_ID = 258
AVP_FIRMWARE_REVISION = 267
AVP_ORIGIN_STATE_ID = 278
AVP_INBAND_SECURITY_ID = 299
AVP_AUTH_SESSION_STATE = 277
AVP_DESTINATION_REALM = 283

# 3GPP SGd AVPs
AVP_USER_IDENTIFIER = 3102
AVP_MSISDN = 701
AVP_SC_ADDRESS = 3300
AVP_SM_RP_UI = 3301

CONFIG_PATH = 'SgdSmsGateway.ini'


class AppConfig(object):
    def __init__(self):
        # identity
        self.server_origin_host = None
        self.server_origin_realm = None
        self.server_product_name = None
        self.server_vendor_id = None
        self.firmware_revision = None
        self.supported_vendor_ids = []

        # network
        self.bind_host = None
        self.diameter_port = None
        self.listen_backlog = None
        self.socket_timeout = None
        self.max_msg_len = None

        # cli
        self.default_a_party = None
        self.default_b_party = None
        self.default_text = None
        self.default_encoding = None
        self.default_vp_rel_minutes = None

        # sgd
        self.destination_realm = None
        self.sc_address = None
        self.user_name = None
        self.auth_session_state = None
        self.session_id_prefix = None

        # sms
        self.enable_multipart = None
        self.truncate_if_multipart_disabled = None
        self.concat_ref_start = None
        self.single_sms_gsm7_septets = None
        self.concat_sms_gsm7_septets = None
        self.single_sms_ucs2_chars = None
        self.concat_sms_ucs2_chars = None
        self.replace_unencodable_gsm7 = None
        self.allow_non_bmp_ucs2 = None


CONFIG = AppConfig()
SERVER_START_TIME = int(time.time())
ORIGIN_STATE_ID = SERVER_START_TIME

# Atomic identifiers / refs
_hbh_counter = itertools.count(int(time.time()) & 0xFFFFFFFF)
_ete_counter = itertools.count((os.getpid() & 0xFFFF) << 16)
_tp_mr_counter = itertools.count(0)
_concat_ref_counter = itertools.count(1)
_session_counter = itertools.count(1)


def next_hbh():
    return next(_hbh_counter) & 0xFFFFFFFF


def next_ete():
    return next(_ete_counter) & 0xFFFFFFFF


def next_tp_mr():
    return next(_tp_mr_counter) & 0xFF


def next_concat_ref():
    return (CONFIG.concat_ref_start + next(_concat_ref_counter) - 1) & 0xFF


def next_session_seq():
    return next(_session_counter) & 0xFFFFFFFF


# =========================
# State
# =========================
connections = deque(maxlen=64)
connections_lock = threading.Lock()
peer_info = {}
peer_info_lock = threading.Lock()
counters = defaultdict(lambda: {'req': 0, 'ans': 0})
counters_lock = threading.Lock()
server_sock = None

# =========================
# GSM 7-bit character tables (TS 23.038 §6.2)
# =========================
GSM7_BASIC = {
    '@': 0x00, '£': 0x01, '$': 0x02, '¥': 0x03, 'è': 0x04, 'é': 0x05,
    'ù': 0x06, 'ì': 0x07, 'ò': 0x08, 'Ç': 0x09, '\n': 0x0A, 'Ø': 0x0B,
    'ø': 0x0C, '\r': 0x0D, 'Å': 0x0E, 'å': 0x0F, 'Δ': 0x10, '_': 0x11,
    'Φ': 0x12, 'Γ': 0x13, 'Λ': 0x14, 'Ω': 0x15, 'Π': 0x16, 'Ψ': 0x17,
    'Σ': 0x18, 'Θ': 0x19, 'Ξ': 0x1A, 'Æ': 0x1C, 'æ': 0x1D, 'ß': 0x1E,
    'É': 0x1F, ' ': 0x20, '!': 0x21, '"': 0x22, '#': 0x23, '¤': 0x24,
    '%': 0x25, '&': 0x26, "'": 0x27, '(': 0x28, ')': 0x29, '*': 0x2A,
    '+': 0x2B, ',': 0x2C, '-': 0x2D, '.': 0x2E, '/': 0x2F,
    '0': 0x30, '1': 0x31, '2': 0x32, '3': 0x33, '4': 0x34, '5': 0x35,
    '6': 0x36, '7': 0x37, '8': 0x38, '9': 0x39, ':': 0x3A, ';': 0x3B,
    '<': 0x3C, '=': 0x3D, '>': 0x3E, '?': 0x3F, '¡': 0x40,
    'A': 0x41, 'B': 0x42, 'C': 0x43, 'D': 0x44, 'E': 0x45, 'F': 0x46,
    'G': 0x47, 'H': 0x48, 'I': 0x49, 'J': 0x4A, 'K': 0x4B, 'L': 0x4C,
    'M': 0x4D, 'N': 0x4E, 'O': 0x4F, 'P': 0x50, 'Q': 0x51, 'R': 0x52,
    'S': 0x53, 'T': 0x54, 'U': 0x55, 'V': 0x56, 'W': 0x57, 'X': 0x58,
    'Y': 0x59, 'Z': 0x5A, 'Ä': 0x5B, 'Ö': 0x5C, 'Ñ': 0x5D, 'Ü': 0x5E,
    '§': 0x5F, '¿': 0x60,
    'a': 0x61, 'b': 0x62, 'c': 0x63, 'd': 0x64, 'e': 0x65, 'f': 0x66,
    'g': 0x67, 'h': 0x68, 'i': 0x69, 'j': 0x6A, 'k': 0x6B, 'l': 0x6C,
    'm': 0x6D, 'n': 0x6E, 'o': 0x6F, 'p': 0x70, 'q': 0x71, 'r': 0x72,
    's': 0x73, 't': 0x74, 'u': 0x75, 'v': 0x76, 'w': 0x77, 'x': 0x78,
    'y': 0x79, 'z': 0x7A, 'ä': 0x7B, 'ö': 0x7C, 'ñ': 0x7D, 'ü': 0x7E,
    'à': 0x7F,
}
GSM7_EXT = {
    '\f': 0x0A,
    '^': 0x14,
    '{': 0x28,
    '}': 0x29,
    '\\': 0x2F,
    '[': 0x3C,
    '~': 0x3D,
    ']': 0x3E,
    '|': 0x40,
    '€': 0x65,
}
GSM7_ESC = 0x1B
GSM7_FALLBACK = 0x3F

RESULT_CODE_TABLE = {
    2001: ("DIAMETER_SUCCESS", "The request was successfully completed."),
    2002: ("DIAMETER_LIMITED_SUCCESS", "Request complete; additional processing required by the application."),
    3001: ("DIAMETER_COMMAND_UNSUPPORTED", "Command-Code not supported by receiver."),
    3002: ("DIAMETER_UNABLE_TO_DELIVER", "Unable to deliver to destination; routing/Dest-Host/Realm issue."),
    3003: ("DIAMETER_REALM_NOT_SERVED", "Destination-Realm not recognized/served."),
    3007: ("DIAMETER_APPLICATION_UNSUPPORTED", "Auth-Application-Id not supported."),
    5001: ("DIAMETER_AVP_UNSUPPORTED", "Mandatory AVP not recognized/supported."),
    5004: ("DIAMETER_INVALID_AVP_VALUE", "AVP had an invalid value."),
    5005: ("DIAMETER_MISSING_AVP", "Missing a required AVP for the command."),
}


# =========================
# Configuration
# =========================
def require_section(cp, section, path):
    if not cp.has_section(section):
        print('[FATAL] Missing section [%s] in %s' % (section, path), file=sys.stderr)
        sys.exit(1)


def require_str(cp, section, key, path):
    if not cp.has_option(section, key):
        print('[FATAL] Missing key [%s] %s in %s' % (section, key, path), file=sys.stderr)
        sys.exit(1)
    raw = cp.get(section, key).strip()
    if not raw:
        print('[FATAL] Empty key [%s] %s in %s' % (section, key, path), file=sys.stderr)
        sys.exit(1)
    return raw


def require_int(cp, section, key, path):
    return int(require_str(cp, section, key, path))


def require_bool(cp, section, key, path):
    if not cp.has_option(section, key):
        print('[FATAL] Missing key [%s] %s in %s' % (section, key, path), file=sys.stderr)
        sys.exit(1)
    return cp.getboolean(section, key)


def require_csv_ints(cp, section, key, path):
    raw = require_str(cp, section, key, path)
    out = []
    for part in raw.split(','):
        part = part.strip()
        if part:
            out.append(int(part))
    if not out:
        print('[FATAL] Empty integer list [%s] %s in %s' % (section, key, path), file=sys.stderr)
        sys.exit(1)
    return out


def load_config(path=CONFIG_PATH):
    cp = configparser.ConfigParser()
    if not cp.read(path):
        print('[FATAL] Configuration file not found: %s' % path, file=sys.stderr)
        sys.exit(1)

    for sec in ('identity', 'network', 'cli', 'sgd', 'sms'):
        require_section(cp, sec, path)

    # identity
    CONFIG.server_origin_host = require_str(cp, 'identity', 'SERVER_ORIGIN_HOST', path)
    CONFIG.server_origin_realm = require_str(cp, 'identity', 'SERVER_ORIGIN_REALM', path)
    CONFIG.server_product_name = require_str(cp, 'identity', 'SERVER_PRODUCT_NAME', path)
    CONFIG.server_vendor_id = require_int(cp, 'identity', 'SERVER_VENDOR_ID', path)
    CONFIG.firmware_revision = require_int(cp, 'identity', 'FIRMWARE_REVISION', path)
    CONFIG.supported_vendor_ids = require_csv_ints(cp, 'identity', 'SUPPORTED_VENDOR_IDS', path)

    # network
    CONFIG.bind_host = require_str(cp, 'network', 'BIND_HOST', path)
    CONFIG.diameter_port = require_int(cp, 'network', 'DIAMETER_PORT', path)
    CONFIG.listen_backlog = require_int(cp, 'network', 'LISTEN_BACKLOG', path)
    CONFIG.socket_timeout = require_int(cp, 'network', 'SOCKET_TIMEOUT', path)
    CONFIG.max_msg_len = require_int(cp, 'network', 'MAX_MSG_LEN', path)

    # cli
    CONFIG.default_a_party = require_str(cp, 'cli', 'DEFAULT_A_PARTY', path)
    CONFIG.default_b_party = require_str(cp, 'cli', 'DEFAULT_B_PARTY', path)
    CONFIG.default_text = require_str(cp, 'cli', 'DEFAULT_TEXT', path)
    CONFIG.default_encoding = require_str(cp, 'cli', 'DEFAULT_ENCODING', path).upper()
    CONFIG.default_vp_rel_minutes = require_int(cp, 'cli', 'DEFAULT_VP_REL_MINUTES', path)

    # sgd
    CONFIG.destination_realm = require_str(cp, 'sgd', 'DESTINATION_REALM', path)
    CONFIG.sc_address = require_str(cp, 'sgd', 'SC_ADDRESS', path)
    CONFIG.user_name = require_str(cp, 'sgd', 'USER_NAME', path)
    CONFIG.auth_session_state = require_int(cp, 'sgd', 'AUTH_SESSION_STATE', path)
    CONFIG.session_id_prefix = require_str(cp, 'sgd', 'SESSION_ID_PREFIX', path)

    # sms
    CONFIG.enable_multipart = require_bool(cp, 'sms', 'ENABLE_MULTIPART', path)
    CONFIG.truncate_if_multipart_disabled = require_bool(cp, 'sms', 'TRUNCATE_IF_MULTIPART_DISABLED', path)
    CONFIG.concat_ref_start = require_int(cp, 'sms', 'CONCAT_REF_START', path)
    CONFIG.single_sms_gsm7_septets = require_int(cp, 'sms', 'SINGLE_SMS_GSM7_SEPTETS', path)
    CONFIG.concat_sms_gsm7_septets = require_int(cp, 'sms', 'CONCAT_SMS_GSM7_SEPTETS', path)
    CONFIG.single_sms_ucs2_chars = require_int(cp, 'sms', 'SINGLE_SMS_UCS2_CHARS', path)
    CONFIG.concat_sms_ucs2_chars = require_int(cp, 'sms', 'CONCAT_SMS_UCS2_CHARS', path)
    CONFIG.replace_unencodable_gsm7 = require_bool(cp, 'sms', 'REPLACE_UNENCODABLE_GSM7', path)
    CONFIG.allow_non_bmp_ucs2 = require_bool(cp, 'sms', 'ALLOW_NON_BMP_UCS2', path)

    if CONFIG.default_encoding not in ('AUTO', 'GSM7', 'UCS2'):
        print('[FATAL] [cli] DEFAULT_ENCODING must be AUTO, GSM7 or UCS2.', file=sys.stderr)
        sys.exit(1)

    try:
        parse_address_spec(CONFIG.default_a_party)
        parse_address_spec(CONFIG.default_b_party)
        parse_address_spec(CONFIG.sc_address)
    except ValueError as e:
        print('[FATAL] Invalid TON.NPI.MSISDN/MSISDN configuration: %s' % e, file=sys.stderr)
        sys.exit(1)


# =========================
# Utilities
# =========================
def rc_to_text(code):
    if code is None:
        return 'None'
    entry = RESULT_CODE_TABLE.get(code)
    return "%s(%s)" % (code, entry[0]) if entry else str(code)


def cmd_name(cmd):
    return {CMD_CER: 'CER', CMD_DWR: 'DWR', CMD_OFR: 'OFR', CMD_TFR: 'TFR'}.get(cmd, str(cmd))


def u24(n):
    return n.to_bytes(3, 'big')


def pad4(b):
    return b + (b"\x00" * ((4 - (len(b) % 4)) % 4))


def recv_all(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('socket closed')
        buf += chunk
    return buf


def _as_u32(b):
    return struct.unpack('!I', b[:4])[0] if len(b) >= 4 else None


def only_digits(s):
    return re.sub(r'\D', '', s or '')


def contains_non_bmp(text):
    return any(ord(ch) > 0xFFFF for ch in text)


def validate_text_for_encoding(text, encoding):
    encoding = (encoding or 'AUTO').upper()
    resolved = detect_encoding(text) if encoding == 'AUTO' else encoding
    if resolved == 'UCS2' and (not CONFIG.allow_non_bmp_ucs2) and contains_non_bmp(text):
        raise ValueError('Text contains non-BMP character(s); strict UCS2 mode rejects characters above U+FFFF.')
    return resolved


# =========================
# Address / TBCD
# =========================
def infer_ton_npi_from_number(number_str):
    raw = (number_str or '').strip()
    if raw.startswith('+') or raw.startswith('00'):
        return 1, 1
    if raw.startswith('0'):
        return 0, 1
    if raw.isdigit() and len(raw) >= 11:
        return 1, 1
    return 0, 1


def parse_address_spec(value):
    """
    Accept either:
      - TON.NPI.MSISDN  (example: 1.1.817085074239 or 0.1.07083029251)
      - legacy raw MSISDN (example: +817085074239 or 07083029251)
    """
    raw = (value or '').strip()
    if not raw:
        raise ValueError('Address is empty')

    m = re.match(r'^(\d+)\.(\d+)\.(.+)$', raw)
    if m:
        ton = int(m.group(1))
        npi = int(m.group(2))
        msisdn_raw = m.group(3).strip()
    else:
        ton, npi = infer_ton_npi_from_number(raw)
        msisdn_raw = raw

    if ton < 0 or ton > 7:
        raise ValueError('TON must be in range 0..7: %r' % raw)
    if npi < 0 or npi > 15:
        raise ValueError('NPI must be in range 0..15: %r' % raw)

    digits = only_digits(msisdn_raw)
    if not digits:
        raise ValueError('MSISDN has no digits: %r' % raw)

    toa = 0x80 | ((ton & 0x07) << 4) | (npi & 0x0F)
    return {'input': raw, 'digits': digits, 'ton': ton, 'npi': npi, 'toa': toa}


def bcd_pack_phone_number(num_digits):
    d = only_digits(num_digits)
    if len(d) % 2 == 1:
        d += 'F'
    out = bytearray()
    for i in range(0, len(d), 2):
        lo = d[i]
        hi = d[i + 1]
        lo_v = 0x0F if lo == 'F' else (ord(lo) - 48)
        hi_v = 0x0F if hi == 'F' else (ord(hi) - 48)
        out.append((hi_v << 4) | lo_v)
    return bytes(out)


def build_isdn_address_string(number_str):
    addr = parse_address_spec(number_str)
    bcd = bcd_pack_phone_number(addr['digits'])
    length = 1 + len(bcd)
    return bytes([length, addr['toa']]) + bcd


# =========================
# AVP builders
# =========================
def build_avp(code, flags, data, vendor_id=None):
    if vendor_id is not None:
        flags |= 0x80
    total_len = 8 + (4 if (flags & 0x80) else 0) + len(data)
    header = struct.pack('!I', code) + bytes([flags]) + u24(total_len)
    if flags & 0x80:
        header += struct.pack('!I', vendor_id if vendor_id is not None else 0)
    return pad4(header + data)


def avp_utf8(code, s):
    return build_avp(code, 0x40, s.encode('utf-8'))


def avp_int32(code, v):
    return build_avp(code, 0x40, struct.pack('!I', v))


def avp_grouped_base(code, inner):
    return build_avp(code, 0x40, b''.join(inner))


def avp_grouped_vendor(code, vendor, inner):
    return build_avp(code, 0xC0, b''.join(inner), vendor_id=vendor)


def avp_host_ip_address(ip_str):
    try:
        addr = socket.inet_aton(ip_str)
        data = struct.pack('!H', 1) + addr
    except OSError:
        try:
            addr = socket.inet_pton(socket.AF_INET6, ip_str)
            data = struct.pack('!H', 2) + addr
        except OSError:
            addr = socket.inet_aton('127.0.0.1')
            data = struct.pack('!H', 1) + addr
            print('[WARN] avp_host_ip_address: cannot parse %r, using 127.0.0.1' % ip_str)
    return build_avp(AVP_HOST_IP_ADDRESS, 0x40, data)


# =========================
# Parser helpers
# =========================
def parse_avps(body):
    i = 0
    L = len(body)
    while i + 8 <= L:
        code = struct.unpack('!I', body[i:i + 4])[0]
        flags = body[i + 4]
        length = int.from_bytes(body[i + 5:i + 8], 'big')
        j = i + 8
        vendor = None
        if flags & 0x80:
            if j + 4 > L:
                break
            vendor = struct.unpack('!I', body[j:j + 4])[0]
            j += 4
        data_len = length - (8 + (4 if vendor is not None else 0))
        if data_len < 0 or j + data_len > L:
            break
        data = body[j:j + data_len]
        pad = (4 - (length % 4)) % 4
        yield {
            'code': code,
            'flags': flags,
            'length': length,
            'vendor_id': vendor,
            'data': data,
            'total_with_pad': length + pad,
        }
        i += length + pad


def bcd_unpack_addr(b):
    s = ''
    for oc in b:
        lo = oc & 0x0F
        hi = (oc >> 4) & 0x0F
        if lo < 10:
            s += str(lo)
        if hi != 0x0F and hi < 10:
            s += str(hi)
    return s


def decode_toa(toa):
    ton_map = {0: 'Unknown', 1: 'International', 2: 'National', 3: 'Network', 4: 'Subscriber', 5: 'Alphanumeric', 6: 'Abbreviated'}
    npi_map = {0: 'Unknown', 1: 'ISDN/E.164', 3: 'Data', 4: 'Telex', 8: 'Natl', 9: 'Private'}
    return ton_map.get((toa >> 4) & 7, 'TON=%d' % ((toa >> 4) & 7)), npi_map.get(toa & 0x0F, 'NPI=%d' % (toa & 0x0F))


def parse_concat_udh(ud):
    if len(ud) < 6:
        return None
    udhl = ud[0]
    if udhl + 1 > len(ud):
        return None
    pos = 1
    end = 1 + udhl
    while pos + 1 < end:
        iei = ud[pos]
        iedl = ud[pos + 1]
        pos += 2
        if pos + iedl > end:
            return None
        if iei == 0x00 and iedl == 3:
            return ud[pos], ud[pos + 1], ud[pos + 2]
        pos += iedl
    return None


def tpdu_human_readable(tpdu):
    try:
        if len(tpdu) < 5:
            return 'TPDU:<too short>'
        fo = tpdu[0]
        mti = fo & 0x03
        udhi = bool(fo & 0x40)
        vpf = (fo >> 3) & 0x03
        mti_name = {1: 'SMS-SUBMIT', 0: 'SMS-DELIVER'}.get(mti, 'MTI=%d' % mti)
        vpf_name = {0: 'not present', 1: 'reserved', 2: 'relative', 3: 'absolute'}.get(vpf, str(vpf))

        pos = 1
        mr = tpdu[pos]
        pos += 1
        da_len = tpdu[pos]
        pos += 1
        toa = tpdu[pos]
        pos += 1
        bcd_len = (da_len + 1) // 2
        da_bcd = tpdu[pos:pos + bcd_len]
        pos += bcd_len
        pid = tpdu[pos]
        pos += 1
        dcs = tpdu[pos]
        pos += 1

        vp_text = 'n/a'
        if vpf == 2 and pos < len(tpdu):
            vp = tpdu[pos]
            pos += 1
            vp_text = '%dm' % ((vp + 1) * 5)
        elif vpf == 3 and pos + 6 <= len(tpdu):
            pos += 6
            vp_text = 'absolute'

        udl = tpdu[pos] if pos < len(tpdu) else 0
        pos += 1
        ud = tpdu[pos:]
        digits = bcd_unpack_addr(da_bcd)
        ton_name, npi_name = decode_toa(toa)

        concat_info = ''
        if udhi:
            parsed = parse_concat_udh(ud)
            if parsed:
                ref, total, seq = parsed
                concat_info = ',Concat(ref=%d,part=%d/%d)' % (ref, seq, total)
            else:
                concat_info = ',UDHI'

        if dcs == 0x00:
            dcs_info = 'GSM7,UDL=%dseptets' % udl
        elif dcs == 0x08:
            dcs_info = 'UCS2,UDL=%dB' % udl
        else:
            dcs_info = 'DCS=0x%02X,UDL=%d' % (dcs, udl)

        return 'TPDU[%s,VPF=%s,MR=%d,DA=%s,TOA=0x%02X(%s,%s),PID=%d,%s,VP=%s%s]' % (
            mti_name, vpf_name, mr, digits, toa, ton_name, npi_name, pid, dcs_info, vp_text, concat_info
        )
    except Exception:
        return 'TPDU:<parse error>'


# =========================
# Diameter message helpers
# =========================
def build_diameter_message(cmd_code, flags, app_id, hop_by_hop, end_to_end, avps):
    body = b''.join(avps)
    length = 20 + len(body)
    header = (
        bytes([DIAMETER_VERSION]) +
        u24(length) +
        bytes([flags]) +
        u24(cmd_code) +
        struct.pack('!I', app_id) +
        struct.pack('!I', hop_by_hop) +
        struct.pack('!I', end_to_end)
    )
    return header + body


def parse_diameter_header(hdr):
    return (
        hdr[0],
        int.from_bytes(hdr[1:4], 'big'),
        hdr[4],
        int.from_bytes(hdr[5:8], 'big'),
        struct.unpack('!I', hdr[8:12])[0],
        struct.unpack('!I', hdr[12:16])[0],
        struct.unpack('!I', hdr[16:20])[0],
    )


def extract_requested_apps(avps):
    auth = set()
    inner_blobs = []
    for a in avps:
        if a['code'] == AVP_VENDOR_SPECIFIC_APP_ID:
            inner_blobs.append(a['data'])
            for iavp in parse_avps(a['data']):
                if iavp['code'] == AVP_AUTH_APPLICATION_ID and len(iavp['data']) >= 4:
                    auth.add(struct.unpack('!I', iavp['data'][:4])[0])
        elif a['code'] == AVP_AUTH_APPLICATION_ID and len(a['data']) >= 4:
            auth.add(struct.unpack('!I', a['data'][:4])[0])
    return {'auth_app_ids': auth, 'vsai': inner_blobs}


# =========================
# SMS encoding + segmentation
# =========================
def gsm7_char_cost(ch):
    return 2 if ch in GSM7_EXT else 1


def gsm7_septet_count(text):
    return sum(gsm7_char_cost(ch) for ch in text)


def can_encode_gsm7(text):
    return all((ch in GSM7_BASIC or ch in GSM7_EXT) for ch in text)


def detect_encoding(text):
    return 'GSM7' if can_encode_gsm7(text) else 'UCS2'


def text_to_gsm7_septets(text):
    septets = []
    for ch in text:
        if ch in GSM7_BASIC:
            septets.append(GSM7_BASIC[ch])
        elif ch in GSM7_EXT:
            septets.extend([GSM7_ESC, GSM7_EXT[ch]])
        else:
            if CONFIG.replace_unencodable_gsm7:
                print("[GSM7] Warning: character %r (U+%04X) not in GSM 7-bit charset; replaced with '?'" % (ch, ord(ch)))
                septets.append(GSM7_FALLBACK)
            else:
                raise ValueError("Character %r (U+%04X) not encodable in GSM 7-bit" % (ch, ord(ch)))
    return septets


def pack_bits_lsb(bit_values):
    out = bytearray()
    current = 0
    count = 0
    for bit in bit_values:
        current |= (bit & 1) << count
        count += 1
        if count == 8:
            out.append(current)
            current = 0
            count = 0
    if count:
        out.append(current)
    return bytes(out)


def pack_gsm7_septets(septets):
    bits = []
    for s in septets:
        for i in range(7):
            bits.append((s >> i) & 1)
    return pack_bits_lsb(bits)


def pack_gsm7_with_udh(udh, septets):
    bits = []
    for b in udh:
        for i in range(8):
            bits.append((b >> i) & 1)
    for s in septets:
        for i in range(7):
            bits.append((s >> i) & 1)
    return pack_bits_lsb(bits)


def truncate_text_gsm7(text, max_septets):
    count = 0
    result = []
    for ch in text:
        cost = gsm7_char_cost(ch)
        if count + cost > max_septets:
            break
        result.append(ch)
        count += cost
    return ''.join(result)


def split_text_gsm7(text, multipart):
    single = CONFIG.single_sms_gsm7_septets
    concat = CONFIG.concat_sms_gsm7_septets
    total = gsm7_septet_count(text)

    if total <= single:
        return [text]
    if not multipart:
        if CONFIG.truncate_if_multipart_disabled:
            print("[SMS] Warning: GSM7 text is %d septets; multipart disabled, truncating to %d septets." % (total, single))
            return [truncate_text_gsm7(text, single)]
        raise ValueError("GSM7 text is %d septets and multipart is disabled." % total)

    parts = []
    rest = text
    while rest:
        chunk = truncate_text_gsm7(rest, concat)
        if not chunk:
            raise ValueError('Unable to segment GSM7 text.')
        parts.append(chunk)
        rest = rest[len(chunk):]
    if len(parts) > 255:
        raise ValueError('Multipart GSM7 message requires %d parts; maximum with 8-bit reference is 255.' % len(parts))
    return parts


def encode_ucs2(text):
    if not CONFIG.allow_non_bmp_ucs2 and contains_non_bmp(text):
        raise ValueError('Text contains non-BMP character(s); strict UCS2 mode rejects characters above U+FFFF.')
    return text.encode('utf-16-be')


def ucs2_unit_length(text):
    if contains_non_bmp(text):
        if not CONFIG.allow_non_bmp_ucs2:
            raise ValueError('Text contains non-BMP character(s); strict UCS2 mode rejects characters above U+FFFF.')
        total = 0
        for ch in text:
            total += 2 if ord(ch) > 0xFFFF else 1
        return total
    return len(text)


def split_text_ucs2(text, multipart):
    single = CONFIG.single_sms_ucs2_chars
    concat = CONFIG.concat_sms_ucs2_chars
    total = ucs2_unit_length(text)

    if total <= single:
        return [text]
    if not multipart:
        if CONFIG.truncate_if_multipart_disabled:
            print("[SMS] Warning: UCS2 text is %d code unit(s); multipart disabled, truncating to %d code unit(s)." % (total, single))
            out = []
            used = 0
            for ch in text:
                need = 2 if ord(ch) > 0xFFFF else 1
                if used + need > single:
                    break
                out.append(ch)
                used += need
            return [''.join(out)]
        raise ValueError("UCS2 text is %d code unit(s) and multipart is disabled." % total)

    parts = []
    current = []
    used = 0
    for ch in text:
        need = 2 if ord(ch) > 0xFFFF else 1
        if used + need > concat:
            parts.append(''.join(current))
            current = [ch]
            used = need
        else:
            current.append(ch)
            used += need
    if current:
        parts.append(''.join(current))
    if len(parts) > 255:
        raise ValueError('Multipart UCS2 message requires %d parts; maximum with 8-bit reference is 255.' % len(parts))
    return parts


def build_concat_udh(ref, total, seq):
    return bytes([0x05, 0x00, 0x03, ref & 0xFF, total & 0xFF, seq & 0xFF])


def calc_relative_vp(vp_rel_minutes):
    if vp_rel_minutes < 5:
        vp_rel_minutes = 5
    if vp_rel_minutes > 720:
        vp_rel_minutes = 720
    return max(0, min(143, vp_rel_minutes // 5 - 1)) & 0xFF


def build_tpdu_submit(dest_addr_text, text, encoding='AUTO', vp_rel_minutes=15, udh=None, tp_mr=None):
    encoding = validate_text_for_encoding(text, encoding)
    fo = 0x11 | (0x40 if udh else 0x00)
    mr = next_tp_mr() if tp_mr is None else (tp_mr & 0xFF)

    dest_addr = parse_address_spec(dest_addr_text)
    toa = dest_addr['toa']
    da_digits = dest_addr['digits']
    da_len = len(da_digits)
    da_bcd = bcd_pack_phone_number(da_digits)

    pid = 0x00
    vp = calc_relative_vp(vp_rel_minutes)

    if encoding == 'GSM7':
        dcs = 0x00
        septets = text_to_gsm7_septets(text)
        if udh:
            ud = pack_gsm7_with_udh(udh, septets)
            udl = ((len(udh) * 8) + 6) // 7 + len(septets)
        else:
            ud = pack_gsm7_septets(septets)
            udl = len(septets)
    elif encoding == 'UCS2':
        dcs = 0x08
        payload = encode_ucs2(text)
        ud = udh + payload if udh else payload
        udl = len(ud)
    else:
        raise ValueError('Unsupported encoding: %s' % encoding)

    return bytes([fo, mr, da_len, toa]) + da_bcd + bytes([pid, dcs, vp, udl]) + ud


def build_segments(dest_addr, text, encoding, vp_rel_minutes):
    encoding = validate_text_for_encoding(text, encoding)
    if encoding == 'GSM7':
        parts = split_text_gsm7(text, CONFIG.enable_multipart)
    elif encoding == 'UCS2':
        parts = split_text_ucs2(text, CONFIG.enable_multipart)
    else:
        raise ValueError('Unsupported encoding: %s' % encoding)

    total = len(parts)
    concat_ref = next_concat_ref() if total > 1 else None
    out = []
    for idx, part_text in enumerate(parts, 1):
        udh = build_concat_udh(concat_ref, total, idx) if total > 1 else None
        tpdu = build_tpdu_submit(dest_addr, part_text, encoding=encoding, vp_rel_minutes=vp_rel_minutes, udh=udh)
        out.append({
            'part_no': idx,
            'total_parts': total,
            'encoding': encoding,
            'text': part_text,
            'udh': udh,
            'concat_ref': concat_ref,
            'tpdu': tpdu,
        })
    return out


def sms_length_summary(text, encoding='AUTO'):
    encoding = validate_text_for_encoding(text, encoding)
    if encoding == 'GSM7':
        n = gsm7_septet_count(text)
        if n <= CONFIG.single_sms_gsm7_septets:
            return '%d/%d septets, 1 part' % (n, CONFIG.single_sms_gsm7_septets)
        parts = split_text_gsm7(text, CONFIG.enable_multipart)
        return '%d septets, %d part(s), %d septets/part when concatenated' % (n, len(parts), CONFIG.concat_sms_gsm7_septets)

    n = ucs2_unit_length(text)
    if n <= CONFIG.single_sms_ucs2_chars:
        return '%d/%d code unit(s), 1 part' % (n, CONFIG.single_sms_ucs2_chars)
    parts = split_text_ucs2(text, CONFIG.enable_multipart)
    return '%d code unit(s), %d part(s), %d code unit(s)/part when concatenated' % (n, len(parts), CONFIG.concat_sms_ucs2_chars)


# =========================
# Counters
# =========================
def inc_counter(cmd, kind):
    with counters_lock:
        counters[cmd][kind] += 1


def get_counters_snapshot():
    with counters_lock:
        return dict((k, dict(v)) for k, v in counters.items())


# =========================
# SGd OFR sender
# =========================
def make_session_id(part_no, total_parts):
    ts = int(time.time() * 1000)
    seq = next_session_seq()
    base = '%s;%s;%s;%08x' % (CONFIG.session_id_prefix, ts, os.getpid(), seq)
    if total_parts > 1:
        return '%s;%03d-%03d' % (base, part_no, total_parts)
    return base


def ofr(dest_addr=None, source_addr=None, text=None, conn=None, hop_by_hop=None, end_to_end=None, encoding=None, vp_rel_minutes=None):
    if conn is None:
        print('[CLI] No active connection to send OFR')
        return

    dest_addr = dest_addr or CONFIG.default_b_party
    source_addr = source_addr or CONFIG.default_a_party
    text = text if text is not None else CONFIG.default_text
    encoding = (encoding or CONFIG.default_encoding or 'AUTO').upper()
    encoding = validate_text_for_encoding(text, encoding)
    vp_rel_minutes = CONFIG.default_vp_rel_minutes if vp_rel_minutes is None else vp_rel_minutes

    segments = build_segments(dest_addr, text, encoding, vp_rel_minutes)
    msisdn_ias = build_isdn_address_string(source_addr)
    sc_ias = build_isdn_address_string(CONFIG.sc_address)
    vsai = avp_grouped_base(AVP_VENDOR_SPECIFIC_APP_ID, [
        avp_int32(AVP_VENDOR_ID, VENDOR_3GPP),
        avp_int32(AVP_AUTH_APPLICATION_ID, APPID_SGD),
    ])

    for seg in segments:
        session_id = make_session_id(seg['part_no'], seg['total_parts'])
        user_identifier = avp_grouped_vendor(AVP_USER_IDENTIFIER, VENDOR_3GPP, [
            build_avp(AVP_MSISDN, 0xC0, msisdn_ias, vendor_id=VENDOR_3GPP),
            avp_utf8(AVP_USER_NAME, CONFIG.user_name),
        ])
        avps = [
            avp_utf8(AVP_SESSION_ID, session_id),
            vsai,
            avp_int32(AVP_AUTH_SESSION_STATE, CONFIG.auth_session_state),
            avp_utf8(AVP_ORIGIN_HOST, CONFIG.server_origin_host),
            avp_utf8(AVP_ORIGIN_REALM, CONFIG.server_origin_realm),
            avp_utf8(AVP_DESTINATION_REALM, CONFIG.destination_realm),
            build_avp(AVP_SC_ADDRESS, 0xC0, sc_ias, vendor_id=VENDOR_3GPP),
            user_identifier,
            build_avp(AVP_SM_RP_UI, 0xC0, seg['tpdu'], vendor_id=VENDOR_3GPP),
        ]
        hbh = next_hbh() if hop_by_hop is None else hop_by_hop
        ete = next_ete() if end_to_end is None else end_to_end
        conn.sendall(build_diameter_message(CMD_OFR, FLAG_REQUEST, APPID_SGD, hbh, ete, avps))
        inc_counter('OFR', 'req')

        extra = ''
        if seg['total_parts'] > 1:
            extra = ' Part=%d/%d Ref=%d' % (seg['part_no'], seg['total_parts'], seg['concat_ref'])
        print("S>> OFR app=%d flags=0x80 SID=%s OH=%s OR=%s DR=%s Encoding=%s%s %s Text=%r" % (
            APPID_SGD, session_id, CONFIG.server_origin_host, CONFIG.server_origin_realm,
            CONFIG.destination_realm, encoding, extra, tpdu_human_readable(seg['tpdu']), seg['text']
        ))


# =========================
# Responders
# =========================
def send_cea(conn, hbh, ete, cer_avps, session_id=''):
    req = extract_requested_apps(cer_avps)
    local_ip = conn.getsockname()[0]
    oh = ''
    orl = ''
    for a in cer_avps:
        if a['code'] == AVP_ORIGIN_HOST:
            oh = a['data'].decode('utf-8', 'ignore')
        elif a['code'] == AVP_ORIGIN_REALM:
            orl = a['data'].decode('utf-8', 'ignore')

    with peer_info_lock:
        peer_info[id(conn)] = {
            'origin_host': oh,
            'origin_realm': orl,
            'requested_auth_apps': sorted(req['auth_app_ids']),
            'requested_sgd': APPID_SGD in req['auth_app_ids'],
        }

    avps = [
        avp_utf8(AVP_ORIGIN_HOST, CONFIG.server_origin_host),
        avp_utf8(AVP_ORIGIN_REALM, CONFIG.server_origin_realm),
        avp_host_ip_address(local_ip),
        avp_int32(AVP_VENDOR_ID, CONFIG.server_vendor_id),
        avp_utf8(AVP_PRODUCT_NAME, CONFIG.server_product_name),
        avp_int32(AVP_ORIGIN_STATE_ID, ORIGIN_STATE_ID),
    ]
    for v in CONFIG.supported_vendor_ids:
        avps.append(avp_int32(AVP_SUPPORTED_VENDOR_ID, v))
    avps.extend([
        avp_int32(AVP_FIRMWARE_REVISION, CONFIG.firmware_revision),
        avp_int32(AVP_INBAND_SECURITY_ID, 0),
        avp_int32(AVP_RESULT_CODE, 2001),
        avp_grouped_base(AVP_VENDOR_SPECIFIC_APP_ID, [
            avp_int32(AVP_VENDOR_ID, VENDOR_3GPP),
            avp_int32(AVP_AUTH_APPLICATION_ID, APPID_SGD),
        ]),
        avp_int32(AVP_AUTH_APPLICATION_ID, APPID_SGD),
    ])

    conn.sendall(build_diameter_message(CMD_CER, FLAG_ANSWER, APPID_BASE, hbh, ete, avps))
    inc_counter('CER', 'ans')
    sid_part = ('SID=%s ' % session_id) if session_id else ''
    print("S>> CEA(2001) app=0 flags=0x00 %sRC=2001(DIAMETER_SUCCESS) OH=%s OR=%s Supported-Auth-App-Id=%d" % (
        sid_part, CONFIG.server_origin_host, CONFIG.server_origin_realm, APPID_SGD
    ))


def send_dwa(conn, hbh, ete, session_id=''):
    avps = [
        avp_utf8(AVP_ORIGIN_HOST, CONFIG.server_origin_host),
        avp_utf8(AVP_ORIGIN_REALM, CONFIG.server_origin_realm),
        avp_int32(AVP_RESULT_CODE, 2001),
    ]
    conn.sendall(build_diameter_message(CMD_DWR, FLAG_ANSWER, APPID_BASE, hbh, ete, avps))
    inc_counter('DWR', 'ans')


def send_ofa(conn, hbh, ete, session_id=''):
    avps = []
    if session_id:
        avps.append(avp_utf8(AVP_SESSION_ID, session_id))
    avps.extend([
        avp_utf8(AVP_ORIGIN_HOST, CONFIG.server_origin_host),
        avp_utf8(AVP_ORIGIN_REALM, CONFIG.server_origin_realm),
        avp_int32(AVP_RESULT_CODE, 2001),
    ])
    conn.sendall(build_diameter_message(CMD_OFR, FLAG_ANSWER, APPID_SGD, hbh, ete, avps))
    inc_counter('OFR', 'ans')
    sid_part = ('SID=%s ' % session_id) if session_id else ''
    print("S>> OFA(2001) app=%d flags=0x00 %sRC=2001(DIAMETER_SUCCESS)" % (APPID_SGD, sid_part))


def send_tfa(conn, hbh, ete, session_id=''):
    avps = []
    if session_id:
        avps.append(avp_utf8(AVP_SESSION_ID, session_id))
    avps.extend([
        avp_utf8(AVP_ORIGIN_HOST, CONFIG.server_origin_host),
        avp_utf8(AVP_ORIGIN_REALM, CONFIG.server_origin_realm),
        avp_int32(AVP_RESULT_CODE, 2001),
    ])
    conn.sendall(build_diameter_message(CMD_TFR, FLAG_ANSWER, APPID_SGD, hbh, ete, avps))
    inc_counter('TFR', 'ans')
    sid_part = ('SID=%s ' % session_id) if session_id else ''
    print("S>> TFA(2001) app=%d flags=0x00 %sRC=2001(DIAMETER_SUCCESS)" % (APPID_SGD, sid_part))


# =========================
# Connection handler
# =========================
def handle_client(conn, addr):
    conn.settimeout(CONFIG.socket_timeout)
    with connections_lock:
        connections.append((conn, addr))
    try:
        while True:
            hdr = recv_all(conn, 20)
            v, length, flags, cmd, app, hbh, ete = parse_diameter_header(hdr)
            if v != DIAMETER_VERSION:
                print('[WARN] Unknown Diameter version %d from %r, closing.' % (v, addr))
                break
            if length < 20 or length > CONFIG.max_msg_len:
                print('[WARN] Invalid message length %d from %r, closing.' % (length, addr))
                break

            body = recv_all(conn, length - 20) if length > 20 else b''
            avps = list(parse_avps(body))
            name = cmd_name(cmd)
            inc_counter(name, 'req' if (flags & FLAG_REQUEST) else 'ans')

            session_id = ''
            for a in avps:
                if a['code'] == AVP_SESSION_ID:
                    session_id = a['data'].decode('utf-8', 'ignore')
                    break

            kv = []
            if session_id:
                kv.append('SID=' + session_id)
            for a in avps:
                if a['code'] == AVP_ORIGIN_HOST:
                    kv.append('OH=' + a['data'].decode('utf-8', 'ignore'))
                elif a['code'] == AVP_ORIGIN_REALM:
                    kv.append('OR=' + a['data'].decode('utf-8', 'ignore'))
                elif a['code'] == AVP_DESTINATION_REALM:
                    kv.append('DR=' + a['data'].decode('utf-8', 'ignore'))
                elif a['code'] == AVP_RESULT_CODE:
                    kv.append('RC=' + rc_to_text(_as_u32(a['data'])))
                elif a['code'] == AVP_SM_RP_UI and a['vendor_id'] == VENDOR_3GPP and (flags & FLAG_REQUEST):
                    kv.append(tpdu_human_readable(a['data']))

            if cmd != CMD_DWR:
                print("R<< %s app=%d flags=0x%02x hbh=%d ete=%d %s" % (name, app, flags, hbh, ete, ' '.join(kv)))

            if flags & FLAG_REQUEST:
                if cmd == CMD_CER:
                    send_cea(conn, hbh, ete, avps, session_id)
                elif cmd == CMD_DWR:
                    send_dwa(conn, hbh, ete, session_id)
                elif cmd == CMD_OFR:
                    send_ofa(conn, hbh, ete, session_id)
                elif cmd == CMD_TFR:
                    send_tfa(conn, hbh, ete, session_id)
    except socket.timeout:
        print('[WARN] Connection timeout (no data in %ss) from %r, closing.' % (CONFIG.socket_timeout, addr))
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
        with connections_lock:
            try:
                for c, a in list(connections):
                    if c is conn:
                        connections.remove((c, a))
                        break
            except ValueError:
                pass
        with peer_info_lock:
            peer_info.pop(id(conn), None)


# =========================
# Server loop + CLI
# =========================
def server_loop(host=None, port=None):
    global server_sock
    host = host or CONFIG.bind_host
    port = CONFIG.diameter_port if port is None else port

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((host, port))
    server_sock.listen(CONFIG.listen_backlog)
    print('Diameter SGd TCP server listening on %s:%s' % (host, port))
    while True:
        conn, addr = server_sock.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


def list_connections():
    with connections_lock:
        if not connections:
            print('[CLI] No active connections')
            return
        for idx, (c, a) in enumerate(connections):
            try:
                lp = c.getsockname()
                rp = c.getpeername()
            except Exception:
                lp = ('?', '?')
                rp = a

            with peer_info_lock:
                peer = peer_info.get(id(c), {})

            peer_desc = ''
            if peer:
                peer_desc = ' peer_oh=%r peer_or=%r req_apps=%r' % (
                    peer.get('origin_host', ''),
                    peer.get('origin_realm', ''),
                    peer.get('requested_auth_apps', []),
                )
            print(' [%d] local=%r peer=%s:%s%s' % (idx, lp, rp[0], rp[1], peer_desc))


def show_counters():
    snap = get_counters_snapshot()
    print('[Counters] cmd:req/ans')
    for k in sorted(set(list(snap.keys()) + ['CER', 'DWR', 'OFR', 'TFR'])):
        v = snap.get(k, {'req': 0, 'ans': 0})
        print(' %3s: %d/%d' % (k, v.get('req', 0), v.get('ans', 0)))


def print_rc_reference():
    print('[Result-Code Reference] (RFC 6733 / IANA)')
    for k in sorted(RESULT_CODE_TABLE.keys()):
        nm, desc = RESULT_CODE_TABLE[k]
        print(' %4d %-30s %s' % (k, nm, desc))


def show_sms_info():
    print('[SMS config / encoding info]')
    print(' Address input format : TON.NPI.MSISDN (legacy raw MSISDN also accepted)')
    print(' Default encoding : %s' % CONFIG.default_encoding)
    print(' Multipart enabled : %s' % CONFIG.enable_multipart)
    print(' Truncate if multipart disabled : %s' % CONFIG.truncate_if_multipart_disabled)
    print(' GSM7 single-part limit : %s septets' % CONFIG.single_sms_gsm7_septets)
    print(' GSM7 multipart part size : %s septets' % CONFIG.concat_sms_gsm7_septets)
    print(' UCS2 single-part limit : %s code unit(s)' % CONFIG.single_sms_ucs2_chars)
    print(' UCS2 multipart part size : %s code unit(s)' % CONFIG.concat_sms_ucs2_chars)
    print(' Concat ref start : %s' % CONFIG.concat_ref_start)
    print(' GSM7 fallback : %s' % CONFIG.replace_unencodable_gsm7)
    print(' Strict UCS2 (reject non-BMP unless enabled) : %s' % (not CONFIG.allow_non_bmp_ucs2))


def choose_connection():
    with connections_lock:
        if not connections:
            print('[CLI] No connection available. Establish a Diameter connection first.')
            return None
        return connections[-1][0]


def cli_loop():
    menu = (
        "\n[CLI] Select option:\n"
        " 1) Send OFR (A-Party, B-Party, SMS text)\n"
        " 2) Show counters\n"
        " 3) Reset counters\n"
        " 4) List connections\n"
        " 5) Show Result-Code reference\n"
        " 6) Show SMS encoding / multipart info\n"
        " 7) Quit\n> "
    )

    while True:
        try:
            choice = input(menu).strip()
        except (EOFError, KeyboardInterrupt):
            choice = '7'

        if choice == '1':
            conn = choose_connection()
            if conn is None:
                continue

            try:
                a = input('A-Party (TON.NPI.MSISDN, default %s): ' % CONFIG.default_a_party).strip() or CONFIG.default_a_party
                b = input('B-Party (Destination TON.NPI.MSISDN, default %s): ' % CONFIG.default_b_party).strip() or CONFIG.default_b_party
                raw_txt = input('SMS text (default %r): ' % CONFIG.default_text)
                txt = raw_txt if raw_txt != '' else CONFIG.default_text
                enc_raw = input('Encoding [AUTO/GSM7/UCS2] (default %s): ' % CONFIG.default_encoding).strip().upper()
                enc = enc_raw or CONFIG.default_encoding
                vp_raw = input('Validity period minutes (default %s): ' % CONFIG.default_vp_rel_minutes).strip()
                vp = int(vp_raw) if vp_raw else CONFIG.default_vp_rel_minutes
            except (EOFError, KeyboardInterrupt):
                a = CONFIG.default_a_party
                b = CONFIG.default_b_party
                txt = CONFIG.default_text
                enc = CONFIG.default_encoding
                vp = CONFIG.default_vp_rel_minutes

            try:
                print('[CLI] Length summary: %s' % sms_length_summary(txt, enc))
                ofr(dest_addr=b, source_addr=a, text=txt, conn=conn, encoding=enc, vp_rel_minutes=vp)
            except Exception as e:
                print('[CLI] Error: %s' % e)

        elif choice == '2':
            show_counters()
        elif choice == '3':
            with counters_lock:
                counters.clear()
            print('[CLI] Counters reset.')
        elif choice == '4':
            list_connections()
        elif choice == '5':
            print_rc_reference()
        elif choice == '6':
            show_sms_info()
        elif choice == '7':
            print('[CLI] Quitting.')
            try:
                if server_sock:
                    server_sock.close()
            except Exception:
                pass
            sys.exit(0)
        else:
            print('[CLI] Invalid selection.')


if __name__ == '__main__':
    load_config()
    threading.Thread(target=server_loop, kwargs={'host': CONFIG.bind_host, 'port': CONFIG.diameter_port}, daemon=True).start()
    try:
        cli_loop()
    except KeyboardInterrupt:
        print('\n[CLI] Terminated by user')
        try:
            if server_sock:
                server_sock.close()
        except Exception:
            pass
        sys.exit(0)
