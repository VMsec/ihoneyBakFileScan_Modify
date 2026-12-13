# -*- coding: UTF-8 -*-
"""ihoneyBakFileScan_Modify —— 备份文件泄露扫描器（准确性优先版）

本版本相对原版的改动集中在三处：

1) 准确性（核心）
   - 归档类后缀必须通过魔数验证（Range GET 取 1KB 实读），HEAD 只做预筛；
   - 文本类后缀（.sql/.dump/...）必须命中 SQL/dump 特征，且排除 HTML/JSON/WAF 页面；
   - 反指纹探测扩展为 3 个不同后缀（.zip/.sql/.txt），覆盖“按后缀给 catch-all 内容”的站点；
   - 解码 Content-Encoding 后再判魔数，干掉“gzip 挑战页伪装成 .gz”的误报；
   - 统一过滤 WAF/错误页特征（含中文拦截提示）；
   - 结果字节数优先取 Content-Range 总长，避免 Range 响应把 64B 当文件大小。

2) 速度
   - 去掉 fake_useragent 的每次请求开销（启动期预生成 UA 池 + 预构造 header 模板）；
   - 每个候选只做一次后缀判定，避免重复扫描后缀表；
   - 命中确认只用 1 次 Range GET（命中极稀疏，几乎不增加请求量）；
   - 支持 --site-workers 多站点并行，吃满多核/多连接。

3) 稳定性
   - 所有 Content-Length/Content-Range 解析容错（脏头、"123, 123"、缺省值）；
   - raw.read 异常（IncompleteRead/连接被掐）退化为“无样本”，不再抛栈；
   - 站点中止前先 drain 在途请求，避免 session.close() 与工作线程竞态；
   - 支持无 scheme 目标（自动 http/https 探测与 https 跳转跟随）；
   - 连接层仅对 connect 做 1 次重试（不放大 read 超时）；
   - Ctrl+C 优雅退出：取消在途、落盘、关闭会话。
"""
from __future__ import annotations

import gzip
import json
import logging
import random
import re
import signal
import sys
import threading
import time
import uuid
import zlib
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    from humanize import naturalsize
except Exception:  # pragma: no cover - optional dependency
    def naturalsize(value, binary=False):  # type: ignore
        try:
            n = float(value)
        except (TypeError, ValueError):
            return str(value)
        units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] if binary else ['B', 'KB', 'MB', 'GB', 'TB']
        step = 1024.0 if binary else 1000.0
        i = 0
        while n >= step and i < len(units) - 1:
            n /= step
            i += 1
        return f"{n:.1f} {units[i]}" if i else f"{int(n)} B"

try:
    from tqdm import tqdm
except Exception:  # pragma: no cover - optional dependency
    tqdm = None  # type: ignore

requests.packages.urllib3.disable_warnings()

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s | %(levelname)-5s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

LOG = logging.getLogger("ihoney")
OUTPUT_LOCK = threading.Lock()

# ────────────────────────────────────────────────
# User-Agent / Header 池（启动期一次性构造）
# ────────────────────────────────────────────────

FALLBACK_USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
]


def _build_ua_pool(size: int = 48) -> List[str]:
    """一次性生成 UA 池；fake_useragent 不可用时退回内置表。"""
    pool: List[str] = []
    try:
        from fake_useragent import UserAgent
        ua = UserAgent()
        for _ in range(size):
            try:
                value = ua.random
            except Exception:
                break
            if value and value not in pool:
                pool.append(value)
    except Exception:
        pass
    if not pool:
        pool = list(FALLBACK_USER_AGENTS)
    return pool


UA_POOL = _build_ua_pool()
HEADER_TEMPLATES: Tuple[Dict[str, str], ...] = tuple(
    {'User-Agent': ua, 'Accept': '*/*', 'Accept-Encoding': 'identity', 'Connection': 'keep-alive'}
    for ua in UA_POOL
)


def make_headers() -> Dict[str, str]:
    return dict(random.choice(HEADER_TEMPLATES))


def make_range_headers(limit: int = 1023) -> Dict[str, str]:
    headers = dict(random.choice(HEADER_TEMPLATES))
    headers['Range'] = f'bytes=0-{limit}'
    return headers


# ────────────────────────────────────────────────
# 基础工具
# ────────────────────────────────────────────────

def safe_int(value: Any, default: int = 0) -> int:
    """容错解析：'123' / '123, 123' / ' 123 ' / None / 'abc'。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    text = str(value).strip().split(',', 1)[0].strip()
    if not text:
        return default
    try:
        return int(text)
    except (TypeError, ValueError):
        return default


CONTENT_RANGE_RE = re.compile(r'bytes\s+\d+-\d+/(\d+|\*)', re.I)


def total_size_from_headers(resp: requests.Response) -> int:
    """优先 Content-Range 总长，其次 Content-Length；非法值返回 0。"""
    content_range = resp.headers.get('Content-Range', '')
    if content_range:
        m = CONTENT_RANGE_RE.search(content_range)
        if m and m.group(1) != '*':
            return safe_int(m.group(1))
    return safe_int(resp.headers.get('Content-Length'))


def content_type_of(resp: requests.Response) -> str:
    return (resp.headers.get('Content-Type', '') or '').split(';', 1)[0].strip().lower()


def has_download_disposition(resp: requests.Response) -> bool:
    value = (resp.headers.get('Content-Disposition', '') or '').lower()
    return 'attachment' in value or 'filename=' in value


def normalize_header_value(value: str) -> str:
    return (value or '').strip().lower()


def get_candidate_suffix(url: str) -> str:
    path = urlparse(url).path.lower()
    for suffix in SUFFIX_FORMAT_SORTED:
        if path.endswith(suffix):
            return suffix
    return ''


DRAIN_LIMIT = 65536


def read_sample(resp: requests.Response, limit: int = 1024, drain: bool = True) -> bytes:
    """从流式响应读样本；读取后若剩余 body 不大则读空，保住 keep-alive 复用。

    真实备份动辄几十 MB，这时不 drain，直接由调用方 close（连接丢弃）。
    """
    try:
        data = resp.raw.read(limit, decode_content=False)
    except Exception:
        return b''
    if drain and data:
        total = safe_int(resp.headers.get('Content-Length'), 0)
        if 0 < total <= DRAIN_LIMIT:
            remaining = total - len(data)
            if remaining > 0:
                try:
                    resp.raw.read(remaining, decode_content=False)
                except Exception:
                    pass
    return data or b''


def decode_encoded_sample(raw: bytes, encoding: str) -> bytes:
    """手动解 Content-Encoding（requests 默认为我们关掉了自动解码路径）。"""
    if not raw:
        return b''
    enc = (encoding or '').strip().lower()
    if enc in ('gzip', 'x-gzip'):
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw)
        except zlib.error:
            try:
                return gzip.decompress(raw)
            except Exception:
                return b''
    if enc == 'deflate':
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompressobj(wbits).decompress(raw)
            except zlib.error:
                continue
        return b''
    # br / zstd 等暂不解码，交由 HTML 特征判定兜底
    return b''


HTML_TOKENS = (
    b'<!doctype', b'<html', b'<head', b'<body', b'<title', b'<script',
    b'<?xml', b'<form', b'<div', b'<meta', b'<table',
)

ERROR_TOKENS = (
    b'404', b'not found', b'access denied', b'forbidden', b'403',
    b'rate limit', b'too many requests', b'bad gateway', b'service unavailable',
    b'upstream', b'just a moment', b'attention required', b'request blocked',
    b'cloudflare', b'incapsula', b'sucuri',
    '访问被拒绝'.encode(), '非法请求'.encode(), '您的请求'.encode(),
    '请求被拦截'.encode(), '安全狗'.encode(), '拒绝访问'.encode(), '页面不存在'.encode(),
)

SQL_SIGNATURE = re.compile(
    rb'(?i)(create\s+table|insert\s+into|drop\s+table|alter\s+table|lock\s+tables'
    rb'|--\s*(mysql|mariadb|postgresql|dump|host:)|/\*!\d|/\*M!|set\s+names'
    rb'|begin\s+transaction|pg_dump|delimiter\s*;|copy\s+.*\s+from\s+stdin)'
)


def looks_like_html(sample: bytes) -> bool:
    probe = sample[:512].lower()
    return any(token in probe for token in HTML_TOKENS)


def looks_like_error_page(sample: bytes) -> bool:
    if not sample:
        return False
    probe = sample[:512].lower()
    return any(token in probe for token in ERROR_TOKENS)


def text_like(sample: bytes) -> bool:
    """文本判定：出现 NUL 直接否，可打印占比需 >= 0.90。"""
    if not sample:
        return False
    probe = sample[:1024]
    if b'\x00' in probe:
        return False
    printable = sum(1 for b in probe if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(probe) >= 0.90


def binary_like(sample: bytes) -> bool:
    return bool(sample) and not text_like(sample)


def is_likely_text_error(sample: bytes) -> bool:
    return looks_like_html(sample) or looks_like_error_page(sample)


# ────────────────────────────────────────────────
# 魔数 / 后缀分类
# ────────────────────────────────────────────────

def _gzip_magic(data: bytes) -> bool:
    return data.startswith(b'\x1f\x8b\x08')


KNOWN_MAGIC_CHECKS = {
    '.zip': lambda d: d.startswith(b'PK\x03\x04') or d.startswith(b'PK\x05\x06') or d.startswith(b'PK\x07\x08'),
    '.jar': lambda d: d.startswith(b'PK\x03\x04'),
    '.war': lambda d: d.startswith(b'PK\x03\x04'),
    '.gz': _gzip_magic,
    '.sql.gz': _gzip_magic,
    '.tgz': _gzip_magic,
    '.tar.gz': _gzip_magic,
    '.tar.tgz': _gzip_magic,
    '.bz2': lambda d: d.startswith(b'BZh'),
    '.tar.bz2': lambda d: d.startswith(b'BZh'),
    '.tbz': lambda d: d.startswith(b'BZh'),
    '.tbz2': lambda d: d.startswith(b'BZh'),
    '.xz': lambda d: d.startswith(b'\xfd7zXZ\x00'),
    '.txz': lambda d: d.startswith(b'\xfd7zXZ\x00'),
    '.tar.xz': lambda d: d.startswith(b'\xfd7zXZ\x00'),
    '.7z': lambda d: d.startswith(b"7z\xbc\xaf'\x1c"),
    '.rar': lambda d: d.startswith(b'Rar!\x1a\x07\x00') or d.startswith(b'Rar!\x1a\x07\x01\x00'),
    '.sqlite': lambda d: d.startswith(b'SQLite format 3\x00'),
    '.sqlite3': lambda d: d.startswith(b'SQLite format 3\x00'),
    '.db': lambda d: d.startswith(b'SQLite format 3\x00'),
    '.tar': lambda d: len(d) >= 262 and d[257:262] == b'ustar',
}

TEXT_SUFFIXES = frozenset({'.sql', '.bak.sql', '.dump', '.dump.sql', '.sql.bak'})
AMBIGUOUS_SUFFIXES = frozenset({'.bak', '.backup', '.dmp'})

WEAK_CONTENT_TOKENS = ('html', 'xml', 'json', 'javascript', 'image/', 'css', 'font', 'audio', 'video', 'pdf')
STRONG_BINARY_TOKENS = (
    'application/zip', 'application/x-zip', 'application/gzip', 'application/x-gzip',
    'application/x-tar', 'application/x-bzip', 'application/x-xz', 'application/x-7z',
    'application/x-rar', 'application/vnd.rar', 'application/x-sqlite3',
    'application/octet-stream', 'application/sql', 'application/x-download',
    'application/force-download', 'binary/octet-stream', 'application/x-compressed',
)


def is_weak_content_type(content_type: str) -> bool:
    if not content_type:
        return False
    return any(token in content_type for token in WEAK_CONTENT_TOKENS)


def is_strong_binary_content_type(content_type: str) -> bool:
    if not content_type:
        return False
    return any(token in content_type for token in STRONG_BINARY_TOKENS)


def has_known_magic(sample: bytes, suffix: str) -> bool:
    checker = KNOWN_MAGIC_CHECKS.get(suffix)
    if checker is None or not sample:
        return False
    try:
        return bool(checker(sample))
    except Exception:
        return False


def has_sql_signature(sample: bytes) -> bool:
    if not sample:
        return False
    probe = sample[:8192]
    if looks_like_html(probe):
        return False
    return bool(SQL_SIGNATURE.search(probe))


# ────────────────────────────────────────────────
# 响应指纹（软 404 / catch-all 识别）
# ────────────────────────────────────────────────

@dataclass(frozen=True)
class Fingerprint:
    status: int
    content_type: str
    content_length: str
    location: str
    sample_hex: str
    etag: str = ''
    last_modified: str = ''

    def matches(self, resp: requests.Response, sample: bytes = b'') -> bool:
        if resp.status_code != self.status:
            return False

        location = normalize_header_value(resp.headers.get('Location', ''))
        if self.location and location == self.location:
            return True

        # 强校验器一致即同一份内容（很多软 404 每次长度会变，但 ETag 不变）
        etag = normalize_header_value(resp.headers.get('ETag', ''))
        if self.etag and etag and etag == self.etag:
            return True
        last_modified = normalize_header_value(resp.headers.get('Last-Modified', ''))
        if self.last_modified and last_modified and last_modified == self.last_modified:
            if normalize_header_value(resp.headers.get('Content-Length', '')) == self.content_length:
                return True

        current_type = content_type_of(resp)
        current_length = normalize_header_value(resp.headers.get('Content-Length', ''))
        current_sample = (sample or b'')[:64].hex()

        same_type = current_type == self.content_type
        same_length = bool(self.content_length) and current_length == self.content_length
        same_sample = bool(self.sample_hex) and bool(current_sample) and current_sample == self.sample_hex

        if same_type and (same_length or same_sample):
            return True
        # 类型不同但逐字节相同的前缀，说明是同一张错误页
        if same_sample and not same_type:
            return True
        return False


def build_fingerprint(resp: requests.Response, sample: bytes = b'') -> Fingerprint:
    return Fingerprint(
        status=resp.status_code,
        content_type=content_type_of(resp),
        content_length=normalize_header_value(resp.headers.get('Content-Length', '')),
        location=normalize_header_value(resp.headers.get('Location', '')),
        sample_hex=(sample or b'')[:64].hex(),
        etag=normalize_header_value(resp.headers.get('ETag', '')),
        last_modified=normalize_header_value(resp.headers.get('Last-Modified', '')),
    )


def matches_any(resp: requests.Response, fingerprints: Sequence[Fingerprint], sample: bytes = b'') -> bool:
    for fp in fingerprints:
        try:
            if fp.matches(resp, sample):
                return True
        except Exception:
            continue
    return False


def is_probably_redirect_trap(resp: requests.Response) -> bool:
    if resp.status_code not in {301, 302, 303, 307, 308}:
        return False
    location = (resp.headers.get('Location', '') or '').lower()
    trap_keywords = ('login', 'signin', 'sign-in', 'auth', 'index.', 'home', 'default', 'error', '404', 'denied')
    return any(keyword in location for keyword in trap_keywords)


# ────────────────────────────────────────────────
# 会话
# ────────────────────────────────────────────────

BUILD_SESSION_RETRIES = 1


def build_session(max_workers: int, retries: Optional[int] = None) -> requests.Session:
    if retries is None:
        retries = BUILD_SESSION_RETRIES
    session = requests.Session()
    session.verify = False
    session.trust_env = False  # 避免系统代理干扰显式 --proxy

    pool_size = max(32, max_workers * 2)
    retry = Retry(
        total=retries,
        connect=retries,
        read=0,          # read 超时不重试，防止超时放大
        redirect=0,
        status=0,
        backoff_factor=0.05,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size,
                          max_retries=retry, pool_block=False)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    session.max_redirects = 3
    return session


# ────────────────────────────────────────────────
# 站点可达性 / 基础 URL 解析
# ────────────────────────────────────────────────

DEFAULT_PORTS = {'http': 80, 'https': 443}


def with_scheme(target: str) -> List[str]:
    """把用户输入展开成候选基址（无 scheme 时 http 优先）。"""
    value = target.strip()
    if not value:
        return []
    if value.startswith(('http://', 'https://')):
        return [value]
    if value.startswith('//'):
        return ['http:' + value, 'https:' + value]
    return ['http://' + value, 'https://' + value]


def probe_reachable(url: str, session: requests.Session, connect_timeout: int,
                    read_timeout: int, proxies: Optional[Dict]) -> Tuple[bool, str, Optional[str]]:
    """返回 (是否可达, 原因, https 升级后的地址)。"""
    try:
        with session.head(
            url,
            headers=make_headers(),
            timeout=(connect_timeout, read_timeout),
            verify=False,
            allow_redirects=False,
            proxies=proxies,
        ) as resp:
            location = resp.headers.get('Location', '')
            if resp.status_code in {301, 302, 303, 307, 308} and location.lower().startswith('https://'):
                return True, f'redirect_https_{resp.status_code}', urljoin(url, location)
            if resp.status_code in {405, 501} or resp.status_code >= 500:
                return True, f'http_status_{resp.status_code}', None
            return True, f'http_status_{resp.status_code}', None
    except requests.exceptions.SSLError as exc:
        return False, f'ssl_error: {exc}', None
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
        return False, f'{type(exc).__name__}: {exc}', None
    except requests.RequestException as exc:
        return False, f'request_error: {exc}', None


def resolve_base_url(target: str, session: requests.Session, connect_timeout: int,
                     read_timeout: int, proxies: Optional[Dict]) -> Tuple[Optional[str], str]:
    """把目标解析成可用基址；返回 (base_url, 说明)。"""
    last_reason = 'unreachable'
    scheme_candidates = with_scheme(target)
    # 显式给了 scheme 时，失败后仍尝试另一种 scheme（很多站点只开了一侧）
    if len(scheme_candidates) == 1:
        only = scheme_candidates[0]
        if only.startswith('http://'):
            scheme_candidates.append('https://' + only[len('http://'):])
        elif only.startswith('https://'):
            scheme_candidates.append('http://' + only[len('https://'):])
    for candidate in scheme_candidates:
        candidate = candidate.rstrip('/') + '/'
        ok, reason, upgrade = probe_reachable(candidate, session, connect_timeout, read_timeout, proxies)
        if not ok:
            last_reason = reason
            continue
        if upgrade:
            upgraded = upgrade.rstrip('/') + '/'
            ok2, reason2, _ = probe_reachable(upgraded, session, connect_timeout, read_timeout, proxies)
            if ok2:
                return upgraded, f'{reason} -> {upgraded}'
            return candidate, f'{reason} (upgrade failed: {reason2})'
        return candidate, reason
    return None, last_reason


def get_not_found_fingerprints(base_url: str, session: requests.Session, connect_timeout: int,
                               read_timeout: int, proxies: Optional[Dict],
                               get_only: bool = False) -> Tuple[List[Fingerprint], bool, bool]:
    """用 3 个后缀各异的不存在文件建指纹，覆盖“按后缀返回 catch-all 内容”的站点。"""
    fingerprints: List[Fingerprint] = []
    head_ok = False
    catchall = False
    marker = uuid.uuid4().hex
    probes = [
        f'__ihoney_{marker}.txt',
        f'__ihoney_{marker}.zip',
        f'__ihoney_{marker}.sql',
    ]
    base = base_url.rstrip('/') + '/'

    for name in probes:
        probe_url = urljoin(base, name)
        if not get_only:
            try:
                with session.head(
                    probe_url,
                    headers=make_headers(),
                    timeout=(connect_timeout, read_timeout),
                    allow_redirects=False,
                    verify=False,
                    proxies=proxies,
                ) as head_resp:
                    if head_resp.status_code in {404, 410}:
                        head_ok = True
                        fingerprints.append(build_fingerprint(head_resp))
                        continue
                    if head_resp.status_code in {200, 206, 301, 302, 303, 307, 308, 403}:
                        head_ok = True
                        fingerprints.append(build_fingerprint(head_resp))
                        # 200/206/403 可能带 body，补一次 GET 拿样本
                        if head_resp.status_code in {200, 206, 403}:
                            pass
                        else:
                            continue
            except requests.RequestException:
                pass

        try:
            with closing(session.get(
                probe_url,
                headers=make_range_headers(),
                timeout=(connect_timeout, read_timeout),
                allow_redirects=False,
                stream=True,
                verify=False,
                proxies=proxies,
            )) as resp:
                sample = read_sample(resp, 1024)
                fingerprints.append(build_fingerprint(resp, sample))
                if resp.status_code in {200, 206}:
                    ctype = content_type_of(resp)
                    body_len = total_size_from_headers(resp) or len(sample)
                    if body_len > 0 and not is_weak_content_type(ctype):
                        catchall = True
        except requests.RequestException:
            continue

    # 去重
    unique: List[Fingerprint] = []
    for fp in fingerprints:
        if fp not in unique:
            unique.append(fp)
    return unique, head_ok, catchall


# ────────────────────────────────────────────────
# 单条候选的判定
# ────────────────────────────────────────────────

MISS = 'miss'
TIMEOUT = 'timeout'


@dataclass
class ScanContext:
    session: requests.Session
    base_url: str
    connect_timeout: int
    read_timeout: int
    proxies: Optional[Dict]
    fingerprints: List[Fingerprint]
    output_path: Path
    seen_results: Set[str]
    skip_head: bool
    delay: float
    strict: bool
    catchall: bool = False
    reject_log: Optional[Any] = None
    control_lock: threading.Lock = field(default_factory=threading.Lock)
    control_cache: Dict[str, Optional[Fingerprint]] = field(default_factory=dict)
    writer: Optional['ResultWriter'] = None
    head_misses: int = 0
    head_miss_limit: int = 30


def reject(ctx: ScanContext, url: str, reason: str) -> str:
    if ctx.reject_log is not None:
        with OUTPUT_LOCK:
            try:
                ctx.reject_log.write(f'{url}\t{reason}\n')
            except OSError:
                pass
    return MISS


def same_suffix_control(suffix: str, ctx: ScanContext) -> Optional[Fingerprint]:
    """取一个“同后缀但不存在”的样本，用于识别按后缀 catch-all 的站点。"""
    if not suffix:
        return None
    with ctx.control_lock:
        if suffix in ctx.control_cache:
            return ctx.control_cache[suffix]

    probe_url = urljoin(ctx.base_url.rstrip('/') + '/', f'__ihoney_ctl_{uuid.uuid4().hex}{suffix}')
    fingerprint: Optional[Fingerprint] = None
    try:
        with closing(ctx.session.get(
            probe_url,
            headers=make_range_headers(),
            timeout=(ctx.connect_timeout, ctx.read_timeout),
            allow_redirects=False,
            stream=True,
            verify=False,
            proxies=ctx.proxies,
        )) as resp:
            sample = read_sample(resp, 1024)
            fingerprint = build_fingerprint(resp, sample)
    except requests.RequestException:
        fingerprint = None

    with ctx.control_lock:
        ctx.control_cache[suffix] = fingerprint
    return fingerprint


def is_catchall_control(control: Fingerprint, resp: requests.Response,
                        sample: bytes) -> bool:
    """不存在的同后缀文件也拿到了 2xx 且类型/长度/内容一致 → 该站点按后缀 catch-all。"""
    if control.status not in {200, 206}:
        return False
    try:
        if control.matches(resp, sample):
            return True
    except Exception:
        pass
    # 随机 body 的 catch-all（每次长度不同）靠类型一致 + 双方都不像真实归档来兜底
    same_type = control.content_type == content_type_of(resp)
    has_body = safe_int(control.content_length) > 0 or bool(control.sample_hex)
    if same_type and has_body and not is_weak_content_type(control.content_type):
        return True
    return False


class ResultWriter:
    """长期持有文件句柄，命中密集时避免反复 open/close。"""

    def __init__(self, path: Path, jsonl_path: Optional[Path] = None) -> None:
        self.lock = threading.Lock()
        self.path = path
        self.handle = open(path, 'a', encoding='utf-8')
        self.jsonl = open(jsonl_path, 'a', encoding='utf-8') if jsonl_path else None

    def write(self, url: str, size_value: int, size_str: str, note: str,
              content_type: str = '') -> None:
        with self.lock:
            try:
                self.handle.write(f"{url} size:{size_str}\n")
                self.handle.flush()
            except OSError as exc:
                logging.warning('Failed to write result file %s: %s', self.path, exc)
            if self.jsonl is not None:
                try:
                    self.jsonl.write(json.dumps({
                        'url': url,
                        'size': size_value,
                        'size_human': size_str,
                        'verify': note,
                        'content_type': content_type,
                    }, ensure_ascii=False) + '\n')
                    self.jsonl.flush()
                except OSError as exc:
                    logging.warning('Failed to write jsonl %s: %s', self.jsonl.name, exc)

    def close(self) -> None:
        for handle in (self.handle, self.jsonl):
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass


def log_success(url: str, size_value: int, ctx: ScanContext, note: str = '',
                content_type: str = '') -> None:
    if size_value <= 0:
        size_value = 0
    size_str = naturalsize(size_value, binary=True) if size_value else 'unknown'

    with OUTPUT_LOCK:
        if url in ctx.seen_results:
            return
        ctx.seen_results.add(url)
        suffix_note = f'  [{note}]' if note else ''
        logging.warning(f"[ success ] {url}  size: {size_str}{suffix_note}")
        if ctx.writer is not None:
            ctx.writer.write(url, size_value, size_str, note, content_type)
            return
        try:
            with open(ctx.output_path, 'a', encoding='utf-8') as f:
                f.write(f"{url} size:{size_str}\n")
        except OSError as exc:
            logging.warning(f"Failed to write result file {ctx.output_path}: {exc}")


def classify_body(sample: bytes, suffix: str, content_type: str,
                  disposition: bool, total: int, strict: bool,
                  catchall: bool = False) -> Tuple[bool, str]:
    """对已取到的样本做最终判定；返回 (是否命中, 说明)。"""
    if not sample:
        return False, 'empty_body'

    encoded_hint = looks_like_html(sample)
    if suffix in KNOWN_MAGIC_CHECKS:
        if has_known_magic(sample, suffix):
            return True, 'magic'
        if not strict:
            if total > 64 and is_strong_binary_content_type(content_type) and not encoded_hint:
                return True, 'ctype_loose'
        return False, 'magic_mismatch'

    if suffix in TEXT_SUFFIXES:
        if not has_sql_signature(sample):
            return False, 'no_sql_signature'
        if total and total < 64:
            return False, 'too_small'
        return True, 'sql_signature'

    # .bak / .backup / .dmp 等无魔数后缀；catch-all 站点上不再采信启发式
    if catchall:
        return False, 'ambiguous_on_catchall'
    if text_like(sample):
        if has_sql_signature(sample):
            return True, 'text_sql'
        if not strict and disposition and total > 64:
            return True, 'attachment_text_loose'
        return False, 'ambiguous_text'
    if binary_like(sample):
        if disposition or is_strong_binary_content_type(content_type):
            if total > 64 or total == 0:
                return True, 'binary_heuristic'
        if not strict and total > 64:
            return True, 'binary_loose'
        return False, 'ambiguous_binary'
    return False, 'unknown_body'


def verify_via_get(url: str, suffix: str, ctx: ScanContext, head_size: Optional[int] = None) -> str:
    """用一次 Range GET 做权威判定（严格模式下所有命中都过这里）。"""
    try:
        resp = ctx.session.get(
            url,
            headers=make_range_headers(),
            timeout=(ctx.connect_timeout, ctx.read_timeout),
            allow_redirects=False,
            stream=True,
            verify=False,
            proxies=ctx.proxies,
        )
    except requests.exceptions.Timeout:
        return TIMEOUT
    except requests.RequestException:
        return MISS

    with closing(resp):
        if resp.status_code in {404, 410}:
            return reject(ctx, url, f'get_status_{resp.status_code}')
        if is_probably_redirect_trap(resp):
            return reject(ctx, url, 'get_redirect_trap')

        content_type = content_type_of(resp)
        if is_weak_content_type(content_type) and suffix not in TEXT_SUFFIXES:
            return reject(ctx, url, f'get_weak_ctype:{content_type}')

        raw = read_sample(resp, 1024 if suffix not in TEXT_SUFFIXES else 8192)
        encoding = resp.headers.get('Content-Encoding', '')
        sample = decode_encoded_sample(raw, encoding) if encoding else raw

        if matches_any(resp, ctx.fingerprints, sample):
            return reject(ctx, url, 'get_fingerprint')

        if not sample:
            return reject(ctx, url, 'get_empty_body')

        if looks_like_html(sample) and suffix not in TEXT_SUFFIXES:
            return reject(ctx, url, 'get_html_body')
        if (text_like(sample) and looks_like_error_page(sample)
                and not has_known_magic(sample, suffix)):
            return reject(ctx, url, 'get_error_page')

        total = total_size_from_headers(resp)
        disposition = has_download_disposition(resp)
        hit, note = classify_body(sample, suffix, content_type, disposition, total,
                                  ctx.strict, ctx.catchall)
        if not hit:
            return reject(ctx, url, f'get_{note}')

        # 低置信命中（无魔数可验的文本/二进制启发式）再做一次同后缀负样本比对，
        # 站点若对任意 <name>.<suffix> 都返回同样的内容，则判为 catch-all。
        if note in {'binary_heuristic', 'sql_signature', 'text_sql',
                    'attachment_text_loose', 'binary_loose', 'ctype_loose'}:
            control = same_suffix_control(suffix, ctx)
            if control is not None and is_catchall_control(control, resp, sample):
                return reject(ctx, url, 'catchall_same_suffix')

        size = total or head_size or 0
        log_success(url, size, ctx, note, content_type)
        return 'hit'


def note_head_miss(ctx: ScanContext) -> None:
    if not ctx.catchall or ctx.skip_head:
        return
    with ctx.control_lock:
        ctx.head_misses += 1
        if ctx.head_misses >= ctx.head_miss_limit:
            ctx.skip_head = True


def check_candidate(candidate: Tuple[str, str], ctx: ScanContext) -> str:
    """单条候选：HEAD 预筛 → 命中/可疑时用 Range GET 确认。"""
    url, suffix = candidate

    if ctx.delay > 0:
        time.sleep(ctx.delay)

    if not ctx.skip_head:
        try:
            resp = ctx.session.head(
                url,
                headers=make_headers(),
                timeout=(ctx.connect_timeout, ctx.read_timeout),
                allow_redirects=False,
                verify=False,
                proxies=ctx.proxies,
            )
        except requests.exceptions.Timeout:
            return TIMEOUT
        except requests.RequestException:
            resp = None

        if resp is not None:
            with closing(resp):
                status = resp.status_code
                if status in {404, 410}:
                    return reject(ctx, url, f'head_status_{status}')
                if matches_any(resp, ctx.fingerprints):
                    return reject(ctx, url, 'head_fingerprint')
                if is_probably_redirect_trap(resp):
                    return reject(ctx, url, 'head_redirect_trap')

                content_type = content_type_of(resp)
                length = safe_int(resp.headers.get('Content-Length'), 0)
                disposition = has_download_disposition(resp)
                weak = is_weak_content_type(content_type)

                if status in {200, 206} and not weak:
                    strong_hint = (
                        has_known_magic_suffix_hint(suffix) and is_strong_binary_content_type(content_type)
                    ) or disposition
                    if strong_hint and length > 4:
                        # HEAD 只说明“像”，最终由 GET 拍板（严格模式）
                        return verify_via_get(url, suffix, ctx, head_size=length)
                    if suffix in TEXT_SUFFIXES and length >= 64:
                        return verify_via_get(url, suffix, ctx, head_size=length)

                if status in {200, 206} and weak and length > 0 and suffix in KNOWN_MAGIC_CHECKS:
                    # 弱类型但后缀有魔数：允许 GET 复核（有些服务器 MIME 配置错）
                    if ctx.strict:
                        return MISS
                    return verify_via_get(url, suffix, ctx, head_size=length)

                should_fallback = (
                    status in {200, 206, 301, 302, 303, 307, 308, 403, 405, 501}
                    or length == 0
                )
                if not should_fallback:
                    return MISS
                if status in {200, 206}:
                    note_head_miss(ctx)

    return verify_via_get(url, suffix, ctx)


def has_known_magic_suffix_hint(suffix: str) -> bool:
    return suffix in KNOWN_MAGIC_CHECKS


# ────────────────────────────────────────────────
# 候选生成
# ────────────────────────────────────────────────

def generate_candidates(base_url: str, prefixes: Sequence[str], suffixes: Sequence[str]) -> List[Tuple[str, str]]:
    parsed = urlparse(base_url)
    domain = (parsed.hostname or '').lower().rstrip('.')
    parts = domain.split('.') if domain else []

    variants: Set[str] = set()

    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        variants.add(domain)
        variants.add(''.join(parts))
        variants.add('_'.join(parts))
    elif parts:
        variants.add(domain)
        variants.add(parts[0])
        variants.add(''.join(parts))
        if len(parts) > 1:
            variants.add('.'.join(parts[1:]))
            variants.add('_'.join(parts[1:]))
        if len(parts) > 2:
            variants.add('.'.join(parts[:-1]))
            variants.add(''.join(parts[:-1]))
            variants.add('_'.join(parts[:-1]))

    final_prefixes = {v for v in variants.union(set(prefixes)) if v}
    base_path = base_url.rstrip('/') + '/'

    candidates: Dict[str, int] = {}
    for prefix in final_prefixes:
        priority = 0 if prefix in variants else HIGH_PRIORITY_RANK.get(prefix.lower(), 2)
        for suffix in suffixes:
            filename = f"{prefix}{suffix}" if suffix.startswith('.') else f"{prefix}.{suffix}"
            url = urljoin(base_path, filename)
            if url not in candidates or priority < candidates[url]:
                candidates[url] = priority

    ordered = sorted(candidates.items(), key=lambda item: (item[1], item[0]))
    return [(url, get_candidate_suffix(url)) for url, _ in ordered]


# ────────────────────────────────────────────────
# 站点扫描
# ────────────────────────────────────────────────

class Stats:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sites = 0
        self.sites_ok = 0
        self.sites_skipped = 0
        self.candidates = 0
        self.scanned = 0
        self.hits = 0
        self.timeouts = 0
        self.aborted_sites = 0
        self.started = time.time()

    def bump(self, **kwargs: int) -> None:
        with self.lock:
            for key, value in kwargs.items():
                setattr(self, key, getattr(self, key) + value)


STATS = Stats()


def scan_one_site(index: int, total: int, raw_target: str,
                  workers: int, connect_timeout: int, read_timeout: int,
                  max_timeouts: int, proxies: Optional[Dict], output_path: Path,
                  prefixes: Sequence[str], seen_results: Set[str], no_head: bool,
                  delay: float, strict: bool, show_progress: bool,
                  resume_done: Optional[Set[str]] = None,
                  reject_log: Optional[Any] = None,
                  writer: Optional['ResultWriter'] = None) -> Optional[str]:
    """返回最终使用的 base_url（用于 resume 记录），不可达时返回 None。"""
    session = build_session(workers)
    try:
        base_url, reason = resolve_base_url(raw_target, session, connect_timeout, read_timeout, proxies)
        if base_url is None:
            print(f"[{index}/{total}] {raw_target}  -> skip: {reason}", flush=True)
            STATS.bump(sites_skipped=1)
            return None
        if resume_done and (base_url in resume_done or raw_target in resume_done):
            print(f"[{index}/{total}] {base_url}  -> skip: already scanned (resume)", flush=True)
            STATS.bump(sites_skipped=1)
            return None

        print(f"[{index}/{total}] {base_url}  ({reason})", flush=True)

        fingerprints, head_ok, catchall = get_not_found_fingerprints(
            base_url, session, connect_timeout, read_timeout, proxies, get_only=no_head
        )
        # catch-all 站点保留 HEAD 预筛（固定 body 的站点头部即可判死），
        # 只把启发式判定关掉，避免随机二进制/文本被当成 .bak/.sql。
        skip_head = no_head or not head_ok
        if catchall:
            print('  -> notice: catch-all responses detected, heuristic checks disabled', flush=True)

        candidates = generate_candidates(base_url, prefixes, SUFFIX_FORMAT)
        site_count = len(candidates)
        if site_count == 0:
            print("  -> skip: no candidates generated", flush=True)
            return base_url

        STATS.bump(sites_ok=1, candidates=site_count)

        ctx = ScanContext(
            session=session,
            base_url=base_url,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            proxies=proxies,
            fingerprints=fingerprints,
            output_path=output_path,
            seen_results=seen_results,
            skip_head=skip_head,
            delay=delay,
            strict=strict,
            catchall=catchall,
            reject_log=reject_log,
            writer=writer,
        )

        window = max(workers, min(workers * 2, 256))
        timeout_count = 0
        aborted = False
        scanned_here = 0
        hits_here = 0

        bar = None
        if show_progress and tqdm is not None:
            bar = tqdm(total=site_count, desc=f"Scanning {base_url}", unit="req", leave=False)

        with ThreadPoolExecutor(max_workers=workers) as executor:
            iterator = iter(candidates)
            pending: Set[Any] = set()

            def fill() -> bool:
                while len(pending) < window and not aborted:
                    try:
                        candidate = next(iterator)
                    except StopIteration:
                        return False
                    pending.add(executor.submit(check_candidate, candidate, ctx))
                return True

            fill()
            while pending:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    try:
                        result = future.result()
                    except Exception as exc:  # 单条候选异常不影响整体
                        LOG.debug('candidate failed: %s', exc)
                        result = MISS
                    scanned_here += 1
                    if bar is not None:
                        bar.update(1)
                    if result == TIMEOUT:
                        timeout_count += 1
                        STATS.bump(timeouts=1)
                        if timeout_count > max_timeouts:
                            aborted = True
                            print(f"  -> abort: too many timeouts ({timeout_count}>{max_timeouts})", flush=True)
                            break
                    elif result == 'hit':
                        hits_here += 1
                if aborted:
                    for pending_future in pending:
                        pending_future.cancel()
                    # 等在途请求自然结束，避免与 session.close() 竞态
                    if pending:
                        wait(pending)
                    pending = set()
                    break
                fill()

            remaining = sum(1 for _ in iterator)
            if bar is not None:
                bar.update(remaining)
                bar.close()

        STATS.bump(scanned=scanned_here, hits=hits_here, aborted_sites=1 if aborted else 0)
        print(f"  -> done: {scanned_here}/{site_count} candidates, {hits_here} hit(s)"
              f"{' (aborted early)' if aborted else ''}", flush=True)
        return base_url
    finally:
        session.close()


def scan_targets(targets: Sequence[str], workers: int, connect_timeout: int, read_timeout: int,
                 max_timeouts: int, proxies: Optional[Dict], output_path: Path,
                 prefixes: Sequence[str], resume: bool = False,
                 state_path: Optional[Path] = None, seen_results: Optional[Set[str]] = None,
                 no_head: bool = False, delay: float = 0.0, strict: bool = True,
                 site_workers: int = 1, reject_log: Optional[Any] = None,
                 jsonl_path: Optional[Path] = None) -> None:
    seen_results = seen_results if seen_results is not None else set()

    completed: Set[str] = set()
    if resume and state_path and state_path.exists():
        try:
            with open(state_path, encoding='utf-8') as f:
                completed = {line.strip() for line in f if line.strip()}
            if completed:
                print(f"Resume mode: {len(completed)} target(s) already scanned, will be skipped")
        except OSError as exc:
            LOG.warning('Failed to read state file %s: %s', state_path, exc)

    state_lock = threading.Lock()

    def mark_done(base_url: str) -> None:
        if state_path is None or not base_url:
            return
        with state_lock:
            try:
                with open(state_path, 'a', encoding='utf-8') as f:
                    f.write(base_url + '\n')
            except OSError as exc:
                LOG.warning('Failed to write state file %s: %s', state_path, exc)

    writer = ResultWriter(output_path, jsonl_path)

    show_progress = site_workers == 1 and sys.stderr.isatty()

    def run_one(index: int, target: str) -> None:
        STATS.bump(sites=1)
        try:
            base_url = scan_one_site(
                index, len(targets), target, workers, connect_timeout, read_timeout,
                max_timeouts, proxies, output_path, prefixes, seen_results,
                no_head, delay, strict, show_progress, completed, reject_log, writer,
            )
            if base_url:
                mark_done(base_url)
        except Exception as exc:  # 单站点异常不中断整体
            LOG.warning('site failed: %s -> %s', target, exc)

    interrupted = False
    try:
        if site_workers <= 1:
            for index, target in enumerate(targets, 1):
                run_one(index, target)
        else:
            with ThreadPoolExecutor(max_workers=site_workers) as pool:
                futures = [pool.submit(run_one, index, target)
                           for index, target in enumerate(targets, 1)]
                for future in futures:
                    future.result()
    except KeyboardInterrupt:
        interrupted = True
        print('\nInterrupted, shutting down...', flush=True)
    finally:
        writer.close()
        elapsed = max(time.time() - STATS.started, 1e-6)
        rate = STATS.scanned / elapsed
        print(
            f"Scan completed | targets: {STATS.sites} (ok {STATS.sites_ok}, skipped {STATS.sites_skipped})"
            f" | candidates: {STATS.candidates} | scanned: {STATS.scanned}"
            f" | hits: {STATS.hits} | timeouts: {STATS.timeouts}"
            f" | {rate:.1f} req/s | {elapsed:.1f}s"
            + (" | INTERRUPTED" if interrupted else ""),
            flush=True,
        )


# ────────────────────────────────────────────────
# 字典
# ────────────────────────────────────────────────

SUFFIX_FORMAT = [
    '.7z', '.backup', '.bak', '.bak.sql', '.bz2', '.db', '.dmp', '.dump',
    '.dump.sql', '.gz', '.jar', '.rar', '.sql', '.sql.bak', '.sql.gz',
    '.sqlite', '.sqlite3', '.tar', '.tar.bz2', '.tar.gz', '.tar.tgz',
    '.tar.xz', '.tbz', '.tbz2', '.tgz', '.txz', '.war', '.xz', '.zip'
]

SUFFIX_FORMAT_SORTED = sorted(SUFFIX_FORMAT, key=len, reverse=True)

HIGH_PRIORITY_PREFIXES = [
    'www', 'web', 'backup', 'bak', 'db', 'data', 'sql', 'database', 'dump',
    'admin', 'wwwroot', 'root', 'test', 'index', 'home'
]
HIGH_PRIORITY_RANK = {name: 1 for name in HIGH_PRIORITY_PREFIXES}

tmp_info_dic = [
    '1', '127.0.0.1', '2010', '2011', '2012', '2013', '2014', '2015', '2016', '2017', '2018', '2019',
    '2020', '2021', '2022', '2023', '2024', '2025', '2026', 'admin', 'archive', 'asp', 'aspx', 'auth', 'back',
    'backup', 'backups', 'bak', 'bbs', 'bin', 'clients', 'code', 'com', 'customers', 'dat', 'data',
    'database', 'db', 'dump', 'engine', 'error_log', 'faisunzip', 'files', 'forum', 'home', 'html',
    'index', 'joomla', 'js', 'jsp', 'local', 'localhost', 'master', 'media', 'members', 'my', 'mysql',
    'new', 'old', 'orders', 'php', 'sales', 'site', 'sql', 'store', 'tar', 'test', 'user', 'users',
    'vb', 'web', 'website', 'wordpress', 'wp', 'www', 'wwwroot', 'root', 'log'
]

# 130 items (commented out)
# tmp_info_dic = ['0','00','000','012','1','111','123','127.0.0.1','2','2010','2011','2012','2013','2014','2015','2016','2017','2018','2019','2020','2021','2022','2023','2024','2025','2026','234','3','333','4','444','5','555','6','666','7','777','8','888','9','999','a','about','admin','app','application','archive','asp','aspx','auth','b','back','backup','backups','bak','bbs','beifen','bin','cache','clients','code','com','config','core','customers','dat','data','database','db','download','dump','engine','error_log','extend','files','forum','ftp','home','html','img','include','index','install','joomla','js','jsp','local','login','localhost','master','media','members','my','mysql','new','old','orders','output','package','php','public','root','runtime','sales','server','shujuku','site','sjk','sql','store','tar','template','test','upload','user','users','vb','vendor','wangzhan','web','website','wordpress','wp','www','wwwroot','wz','log','数据库','数据库备份','网站','网站备份']

TMP_INFO_DIC = list(dict.fromkeys(tmp_info_dic))


def normalize_targets(raw_targets: Iterable[str]) -> List[str]:
    normalized: List[str] = []
    seen: Set[str] = set()
    for target in raw_targets:
        value = (target or '').strip()
        if not value or value.startswith('#'):
            continue
        if '://' not in value:
            value = 'http://' + value.lstrip('/')
        key = value.rstrip('/')
        if key in seen:
            continue
        seen.add(key)
        normalized.append(key)
    return normalized


# ────────────────────────────────────────────────
# Main
# ────────────────────────────────────────────────

def main() -> None:
    usageexample = '\n Example: python3 ihoneyBakFileScan_Modify.py -t 100 -f url.txt -o result.txt\n'
    usageexample += ' '
    usageexample += 'python3 ihoneyBakFileScan_Modify.py -u https://www.example.com/ -o result.txt'

    parser = ArgumentParser(
        add_help=True,
        usage=usageexample,
        description='A Website Backup File Leak Scan Tool (accuracy-first edition).'
    )
    parser.add_argument('-f', '--url-file', dest='url_file', help='Example: url.txt')
    parser.add_argument('-t', '--thread', dest='max_threads', nargs='?', type=int, default=20,
                        help='Max worker threads per site (default: 20)')
    parser.add_argument('-u', '--url', dest='url', nargs='?', type=str,
                        help='Example: http://www.example.com/ or http://192.168.1.1')
    parser.add_argument('-d', '--dict-file', dest='dict_file', nargs='?', help='Example: dict.txt')
    parser.add_argument('-o', '--output-file', dest='output_file', help='Example: result.txt')
    parser.add_argument('-p', '--proxy', dest='proxy',
                        help='Example: socks5://127.0.0.1:1080 or socks5://user:pass@host:port')
    parser.add_argument('--connect-timeout', dest='connect_timeout', type=int, default=3,
                        help='TCP connect timeout in seconds (default: 3)')
    parser.add_argument('--read-timeout', dest='read_timeout', type=int, default=10,
                        help='Response header/read timeout in seconds (default: 10)')
    parser.add_argument('--max-timeouts', dest='max_timeouts', type=int, default=10,
                        help='Skip a site after this many candidate timeouts (default: 10)')
    parser.add_argument('--no-head', dest='no_head', action='store_true',
                        help='Skip the HEAD pre-check and use GET requests only')
    parser.add_argument('--delay', dest='delay', type=float, default=0.0,
                        help='Delay in seconds before each candidate request (default: 0)')
    parser.add_argument('--resume', dest='resume', action='store_true',
                        help='Skip targets already recorded as completed in the state file')
    parser.add_argument('--site-workers', dest='site_workers', type=int, default=1,
                        help='Scan this many sites in parallel (default: 1)')
    parser.add_argument('--loose', dest='strict', action='store_false', default=True,
                        help='Loosen verification (more hits, more false positives)')
    parser.add_argument('--reject-log', dest='reject_log',
                        help='Write every rejected candidate with reason to this file')
    parser.add_argument('--jsonl', dest='jsonl', help='Also write hits as JSON lines to this file')
    parser.add_argument('--no-retry', dest='retries', action='store_false', default=True,
                        help='Disable the single connect-level retry')

    args = parser.parse_args()

    if not args.max_threads or args.max_threads < 1:
        parser.error('--thread must be greater than 0')
    if args.connect_timeout < 1:
        parser.error('--connect-timeout must be greater than 0')
    if args.read_timeout < 1:
        parser.error('--read-timeout must be greater than 0')
    if args.max_timeouts < 1:
        parser.error('--max-timeouts must be greater than 0')
    if args.delay < 0:
        parser.error('--delay must be >= 0')
    if args.site_workers < 1:
        parser.error('--site-workers must be greater than 0')

    output_path = Path(args.output_file) if args.output_file else Path('result.txt')
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.touch(exist_ok=True)

    state_path = Path(str(output_path) + '.state')

    seen_results: Set[str] = set()
    try:
        with open(output_path, encoding='utf-8') as f:
            for line in f:
                url = line.strip().rsplit(' size:', 1)[0]
                if url:
                    seen_results.add(url)
    except Exception:
        pass

    proxies: Optional[Dict] = None
    if args.proxy:
        proxies = {'http': args.proxy, 'https': args.proxy}

    targets: List[str] = []
    if args.url:
        targets = normalize_targets([args.url])
    elif args.url_file:
        try:
            with open(args.url_file, encoding='utf-8') as f:
                targets = normalize_targets(f.readlines())
        except Exception as exc:
            print(f'[ERROR] Cannot read file {args.url_file}: {exc}')
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)

    if not targets:
        print('[ERROR] no valid target given')
        sys.exit(1)

    active_prefixes = list(TMP_INFO_DIC)
    if args.dict_file:
        try:
            with open(args.dict_file, encoding='utf-8') as f:
                custom = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            active_prefixes = list(dict.fromkeys(active_prefixes + custom))
        except Exception as exc:
            LOG.warning('Failed to load custom dict: %s', exc)

    reject_handle = None
    if args.reject_log:
        try:
            reject_handle = open(args.reject_log, 'a', encoding='utf-8')
        except OSError as exc:
            LOG.warning('Cannot open reject log %s: %s', args.reject_log, exc)

    global BUILD_SESSION_RETRIES
    BUILD_SESSION_RETRIES = 1 if args.retries else 0

    try:
        scan_targets(
            targets,
            args.max_threads,
            args.connect_timeout,
            args.read_timeout,
            args.max_timeouts,
            proxies,
            output_path,
            active_prefixes,
            resume=args.resume,
            state_path=state_path,
            seen_results=seen_results,
            no_head=args.no_head,
            delay=args.delay,
            strict=args.strict,
            site_workers=args.site_workers,
            reject_log=reject_handle,
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
        )
    finally:
        if reject_handle is not None:
            reject_handle.close()


if __name__ == '__main__':
    main()
