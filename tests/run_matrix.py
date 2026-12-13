# -*- coding: utf-8 -*-
"""Accuracy + speed harness: run original and new scanner against every trap mode."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = str(ROOT / '.venv' / 'bin' / 'python')
SITE = str(ROOT / 'tests' / 'fake_sites.py')

MODES = ['clean', 'catchall_bin', 'catchall_text', 'gzip_waf', 'spa', 'tiny_head',
         'mislabel_zip', 'soft404_text', 'catchall_dynbin', 'head_liar',
         'sql_mariadb', 'chunked_zip']
ALL_HITS = {'www.zip', 'backup.sql', 'db.tar.gz', 'data.sqlite', 'wp.7z', 'old.bak', 'site.tar'}
EXPECTED = {
    'clean': ALL_HITS,
    'catchall_bin': set(), 'catchall_text': set(), 'gzip_waf': set(),
    'spa': set(), 'tiny_head': set(),
    'mislabel_zip': ALL_HITS - {'www.zip'},   # zip 被错误标成 text/html
    'soft404_text': set(),
    'catchall_dynbin': set(),
    'head_liar': set(),
    'sql_mariadb': {'db.sql'},
    'chunked_zip': {'www.zip'},
}


ORIG = ROOT / 'tests' / 'original.py'


def ensure_original():
    """取“本次改动之前”的版本作基线：从 HEAD 往前找第一个与工作区不同的 blob。"""
    if ORIG.exists():
        return
    env = os.environ.get('ORIGINAL_SCANNER')
    if env:
        ORIG.write_text(Path(env).read_text(encoding='utf-8'), encoding='utf-8')
        return

    target = ROOT / 'ihoneyBakFileScan_Modify.py'
    current = target.read_bytes()
    revs = subprocess.run(['git', '-C', str(ROOT), 'log', '--format=%H', '-n', '8',
                           '--', 'ihoneyBakFileScan_Modify.py'],
                          capture_output=True, text=True).stdout.split()
    for rev in revs:
        blob = subprocess.run(['git', '-C', str(ROOT), 'show', f'{rev}:ihoneyBakFileScan_Modify.py'],
                              capture_output=True)
        if blob.returncode == 0 and blob.stdout != current:
            ORIG.write_bytes(blob.stdout)
            return
    raise SystemExit('cannot locate a pre-change baseline; set ORIGINAL_SCANNER=/path/to/old.py')


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_site(mode):
    port = free_port()
    env = dict(os.environ, MODE=mode, FAKE_LATENCY='0.005')
    proc = subprocess.Popen([PY, SITE, str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
            return proc, port
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError('site failed to start: ' + mode)


def run(scanner, port, extra, tag, threads=20):
    out = ROOT / 'tests' / f'out_{tag}.txt'
    if out.exists():
        out.unlink()
    cmd = [PY, str(ROOT / scanner), '-u', f'http://127.0.0.1:{port}/',
           '-t', str(threads), '-o', str(out)] + extra
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = time.time() - t0
    hits = []
    if out.exists():
        hits = [l.strip() for l in out.read_text().splitlines() if l.strip()]
    return elapsed, hits, proc


def main():
    ensure_original()
    scenarios = [
        ('original', 'tests/original.py', []),
        ('new', 'ihoneyBakFileScan_Modify.py', []),
        ('new_loose', 'ihoneyBakFileScan_Modify.py', ['--loose']),
    ]
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for mode in MODES:
        if only and only != mode:
            continue
        proc, port = start_site(mode)
        try:
            print(f'\n=== MODE {mode} ===')
            for name, scanner, extra in scenarios:
                elapsed, hits, res = run(scanner, port, extra, name)
                names = sorted({Path(h.split(' size:')[0]).name for h in hits})
                exp = EXPECTED[mode]
                fp = sorted(set(names) - exp)
                fn = sorted(exp - set(names))
                if not fp and not fn:
                    verdict = f'  OK (exact {len(exp)})'
                else:
                    verdict = f'  FP={fp} FN={fn}'
                print(f'  {name:10s} {elapsed:6.2f}s  hits={len(names):3d} {verdict}')
                if fp or fn:
                    print('     stderr: ' + (res.stderr or '')[-500:].replace('\n', ' | '))
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == '__main__':
    main()
