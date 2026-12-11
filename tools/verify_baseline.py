#!/usr/bin/env python3
"""Offline ACL1 acceptance, crash recovery and concurrent benchmark."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import select
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
SEED = 86153
WORKERS = 2
PACKS = 6
WARMUP = 1
REPETITIONS = 3
SUBJECTS = 64
OBJECTS = 256
RULES = 12
ROUND_LIMIT = 90
SUITE_LIMIT = 600
COMMAND = ['python3', '-B', 'tools/verify_baseline.py']
sys.dont_write_bytecode = True


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def canonical(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii') + b'\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.write_bytes(canonical(value))


def python_executable():
    return sys.executable or shutil.which('python3') or os.readlink('/proc/self/exe')


def read_metadata(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return 'unknown'


def machine():
    return {'measured_at': datetime.now(timezone.utc).isoformat(), 'machine': platform.node() or 'unknown', 'architecture': platform.machine(),
            'execution_platform': platform.platform(), 'execution_kernel': sys.platform,
            'host_platform': os.getenv('BASELINE_HOST_PLATFORM', 'unknown'),
            'image_id': os.getenv('BASELINE_IMAGE_ID', 'unknown'),
            'python': platform.python_version(),
            'observed_limits': {key: read_metadata('/sys/fs/cgroup/' + key)
                                for key in ('cpu.max', 'memory.max', 'pids.max')}}


def test_suite(source, evidence, limit):
    command = [python_executable(), '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    with (evidence / 'tests.stdout').open('wb') as out, (evidence / 'tests.stderr').open('wb') as err:
        with subprocess.Popen(command, cwd=source, stdout=out, stderr=err,
                              start_new_session=True) as child:
            try:
                child.wait(timeout=max(0, limit - time.monotonic()))
            except BaseException:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
                raise
            finally:
                save(evidence / 'tests-status.json', {'command': command, 'exit_status': child.returncode})
    logs = {key: (evidence / f'tests.{key}').read_text(errors='replace') for key in ('stdout', 'stderr')}
    for value in logs.values():
        print(value, end='', flush=True)
    require(child.returncode == 0, 'full test suite failed')
    return logs


def prepare(directory, oracle):
    rng = random.Random(SEED)
    names = [f'acl-team-{number:03d}' for number in range(SUBJECTS)]
    corpus = []
    inputs = []
    queries = []
    for pack in range(WORKERS * PACKS):
        rows = [['subjects', names]]
        requested = []
        for target in range(OBJECTS):
            local = target % 16
            parent = None if local == 0 else target - local + (local - 1) // 2
            shield = int(local != 0 and rng.randrange(8) == 0)
            aces = [[rng.randrange(SUBJECTS), rng.randrange(2), rng.choice((0, 1, 3, 5, 7)),
                     rng.randrange(1, 64)] for _ in range(RULES)]
            # Guarantee that each tree exercises a recursive rule through its left branch.
            if local == 0:
                aces[0] = [0, 1, 7, 21]
            if local in (1, 3, 7, 15):
                shield = 0
            mask = 0 if target % 17 == 0 else rng.randrange(1, 64)
            token = [] if target % 13 == 0 else sorted(rng.sample(range(SUBJECTS), 8))
            if local == 15:
                mask, token = 63, [0, *[subject for subject in token if subject != 0]]
            rows.append(['object', parent, shield, aces])
            requested.append((target, mask, token))
        content = b''.join(map(canonical, rows))
        query_data = b''.join(map(canonical, requested))
        fixture = [row[1:] for row in rows[1:]]
        expected = [oracle(fixture, *query) for query in requested]
        path = directory / f'{pack}.jsonl'
        path.write_bytes(content)
        corpus.append((path, requested, expected))
        inputs.append(content)
        queries.append(query_data)
    return corpus, {'input_sha256': sha(b''.join(inputs)), 'query_sha256': sha(b''.join(queries)),
                    'input_bytes': sum(map(len, inputs)), 'query_bytes': sum(map(len, queries))}


def worker(index, pipes, corpus, directory, evidence):
    from acl_inheritance_descriptors import decide, decode_stream, derive
    from acl_inheritance_descriptors.files import convert, stable_input

    ready_r, ready_w, start_r, start_w = pipes
    try:
        with (evidence / f'worker-{index}.stdout').open('wb') as out, (evidence / f'worker-{index}.stderr').open('wb') as err:
            os.dup2(out.fileno(), 1)
            os.dup2(err.fileno(), 2)
            os.close(ready_r)
            os.close(start_w)
            os.write(ready_w, b'1')
            os.close(ready_w)
            require(os.read(start_r, 1) == b'1', 'start barrier closed')
            os.close(start_r)
            started = time.monotonic()
            results = []
            for number, (path, queries, _) in enumerate(corpus):
                pack_path = directory / f'{number}.acl'
                with stable_input(path) as source:
                    bundle = convert('encode', source, pack_path)
                with stable_input(pack_path) as source:
                    reread = decode_stream(source)
                require(bundle == reread, 'pack roundtrip differs')
                results.append([(derive(reread, target), decide(reread, target, mask, token))
                                for target, mask, token in queries])
            finished = time.monotonic()
            save(directory / 'results.json', {'started': started, 'finished': finished, 'results': results})
        os._exit(0)
    except BaseException:
        traceback.print_exc()
        os._exit(1)


def run_round(index, scratch, evidence, corpus, suite_limit):
    directory = scratch / f'round-{index}'
    logs = evidence / directory.name
    directory.mkdir()
    logs.mkdir()
    active = {}
    statuses = []
    results = []
    ready_r, ready_w = os.pipe()
    start_r, start_w = os.pipe()
    pipes = (ready_r, ready_w, start_r, start_w)
    open_fds = set(pipes)
    deadline = min(time.monotonic() + ROUND_LIMIT, suite_limit)

    def close(fd):
        os.close(fd)
        open_fds.remove(fd)

    def reaped(pid, status, usage):
        statuses.append({'worker': active.pop(pid), 'pid': pid,
                         'exit_status': os.waitstatus_to_exitcode(status), 'ru_maxrss': usage.ru_maxrss})

    try:
        for number in range(WORKERS):
            own_work = directory / str(number)
            own_work.mkdir()
            pid = os.fork()
            if pid == 0:
                worker(number, pipes, corpus[number * PACKS:(number + 1) * PACKS], own_work, logs)
            active[pid] = number
        close(ready_w)
        close(start_r)
        received = b''
        while len(received) < WORKERS:
            require(select.select([ready_r], [], [], max(0, deadline - time.monotonic()))[0],
                    'workers did not reach barrier before deadline')
            chunk = os.read(ready_r, WORKERS - len(received))
            require(chunk, 'worker readiness pipe closed early')
            received += chunk
        close(ready_r)
        release = time.monotonic()
        require(os.write(start_w, b'1' * WORKERS) == WORKERS, 'start barrier short write')
        close(start_w)
        while active:
            require(time.monotonic() < deadline, 'worker deadline')
            for pid in tuple(active):
                finished, status, usage = os.wait4(pid, os.WNOHANG)
                if finished:
                    reaped(pid, status, usage)
            if active:
                time.sleep(0.01)
        require(all(row['exit_status'] == 0 for row in statuses), 'worker exited unsuccessfully')
        for number in range(WORKERS):
            payload = json.loads((directory / str(number) / 'results.json').read_bytes())
            expected = [entry[2] for entry in corpus[number * PACKS:(number + 1) * PACKS]]
            require(payload.pop('results') == json.loads(canonical(expected)), 'independent ACL oracle mismatch')
            results.append(payload)
        require(release <= min(row['started'] for row in results), 'invalid start measurements')
        require(max(row['started'] for row in results) < min(row['finished'] for row in results),
                'worker intervals did not overlap')
        duration = max(row['finished'] for row in results) - release
        return {'round': index, 'duration_s': duration, 'release': release,
                'intervals': results, 'workers': sorted(statuses, key=lambda row: row['worker'])}
    finally:
        for fd in open_fds:
            os.close(fd)
        for pid in active:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid in tuple(active):
            _, status, usage = os.wait4(pid, 0)
            reaped(pid, status, usage)
        save(logs / 'status.json', statuses)
        for stream in ('stdout', 'stderr'):
            for log in sorted(logs.glob(f'*.{stream}')):
                value = log.read_text(errors='replace')
                if value:
                    print(f'{directory.name}/{log.name}\n{value}', end='', flush=True)


def execute(scratch, evidence):
    deadline = time.monotonic() + SUITE_LIMIT
    source = scratch / 'source'
    source.mkdir()
    for folder in ('acl_inheritance_descriptors', 'tests', 'tools'):
        destination = source / folder
        destination.mkdir()
        for path in sorted((ROOT / folder).glob('*.py')):
            shutil.copyfile(path, destination / path.name)
    source_hash = hashlib.sha256()
    for path in sorted(source.rglob('*.py')):
        content = path.read_bytes()
        relative = str(path.relative_to(source))
        compile(content, relative, 'exec', dont_inherit=True)
        source_hash.update(canonical([relative, sha(content)]))
    sys.path.insert(0, str(ROOT))
    import acl_inheritance_descriptors as original
    imported = Path(original.__file__).resolve()
    require(imported.parent == ROOT / 'acl_inheritance_descriptors', 'wrong production import path')
    del sys.modules['acl_inheritance_descriptors']
    sys.path.pop(0)
    sys.path[:0] = [str(source), str(source / 'tests')]
    from fixtures import oracle
    metadata = machine()
    metadata['original_module_path'] = str(imported)
    metadata['isolated_source_sha256'] = source_hash.hexdigest()
    save(evidence / 'metadata.json', {'command': COMMAND, 'environment': metadata})
    test_logs = test_suite(source, evidence, deadline)
    corpus_dir = scratch / 'corpus'
    corpus_dir.mkdir()
    corpus, digests = prepare(corpus_dir, oracle)
    history = []
    for index in range(WARMUP + REPETITIONS):
        history.append(run_round(index, scratch, evidence, corpus, deadline))
        save(evidence / 'rounds.json', history)
    measured = history[WARMUP:]
    raw = [worker['ru_maxrss'] for item in measured for worker in item['workers']]
    require(len(raw) == 6 and min(raw) > 0, 'missing worker RSS')
    units = {'linux': 1, 'darwin': 1024}
    require(sys.platform in units, 'unknown wait4 RSS unit')
    throughput = statistics.median(WORKERS * PACKS / item['duration_s'] for item in measured)
    rss = max(raw) / units[sys.platform]
    require(all(math.isfinite(value) and value > 0 for value in (throughput, rss)), 'invalid measurement')
    require(time.monotonic() < deadline, 'suite deadline')
    return {
        'kind': 'systems-baseline-v1', 'command': COMMAND,
        'workload': {'records': WORKERS * PACKS, 'concurrency': WORKERS, 'warmup': WARMUP,
                     'repetitions': REPETITIONS, 'seed': SEED, 'subjects_per_pack': SUBJECTS,
                     'objects_per_pack': OBJECTS, 'aces_per_object': RULES, 'queries_per_pack': OBJECTS,
                     **digests},
        'checks': [{'name': name, 'passed': True} for name in (
            'offline compile and frozen golden codec with independent per-bit oracle',
            'malformed input and chunk-stable diagnostics with terminal decoder reset',
            'blocked stdin expires and worker deadline kills and reaps active PIDs',
            'overlapping worker intervals and exact oracle comparison on every query',
            'SIGKILL after synced staging preserves old bytes for encode and decode',
            'same-target contention, restart, stale cleanup, and exact recovered output')],
        'measurements': [{'name': 'throughput', 'value': throughput, 'unit': 'packs/s'},
                         {'name': 'peak_rss', 'value': rss, 'unit': 'KiB'}],
        'rss_scope': 'Maximum of six formal worker lifecycle wait4 ru_maxrss values; excludes warmup, recovery, controller and container.',
        'rounds': history, 'environment': metadata, 'test_output': test_logs, 'exit_status': 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='acl1-baseline-') as temporary:
        scratch = Path(temporary)
        evidence = args.report_dir or scratch / 'evidence'
        evidence.mkdir(parents=True, exist_ok=True)
        try:
            report = execute(scratch, evidence)
        except BaseException:
            failure = traceback.format_exc()
            (evidence / 'failure.txt').write_text(failure)
            print(failure, file=sys.stderr, end='')
            return 1
        report_bytes = canonical(report)
        (evidence / 'report.json').write_bytes(report_bytes)
        (evidence / 'report.sha256').write_text(sha(report_bytes) + '\n')
        print(report_bytes.decode('ascii'), end='', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
