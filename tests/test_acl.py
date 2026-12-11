import io
import json
import os
from pathlib import Path
import select
import signal
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

from acl_inheritance_descriptors import ACLError, Bundle, Decoder, Object, decide, decode_stream, derive, encode
from acl_inheritance_descriptors.files import publish
from acl_inheritance_descriptors.text import read_text
from fixtures import GOLD, TEXT, oracle


PYTHON = sys.executable or shutil.which('python3') or os.readlink('/proc/self/exe')
CLI = [PYTHON, '-B', '-m', 'acl_inheritance_descriptors']
BARRIER = '''
import os, select, sys
from acl_inheritance_descriptors.__main__ import main
ready, hold = map(int, sys.argv[1:3])
def pause():
    os.write(ready, b'1')
    if not select.select([hold], [], [], 15)[0] or os.read(hold, 1) != b'1':
        raise RuntimeError('barrier closed or timed out')
raise SystemExit(main(sys.argv[3:], after_sync=pause))
'''


def patched(offset, data):
    result = bytearray(GOLD[:-4])
    result[offset:offset + len(data)] = data
    return bytes(result) + struct.pack('<I', zlib.crc32(result))


def bad_packets():
    return [
        (b'BAD!' + GOLD[4:], 'magic', 0),
        (GOLD[:-1] + b'\0', 'checksum', 82),
        (GOLD + b'!', 'trailing_bytes', 86),
        (patched(30, b'\x01\0'), 'parent_cycle', 30),
        (patched(30, b'\x04\0'), 'parent_reference', 30),
        (patched(23, b'\x02\x03'), 'subject_order', 25),
        (patched(23, b'\x02\x03ice'), 'subject_prefix', 23),
        (patched(36, b'\x02'), 'flags', 36),
        (patched(36, b'\x04'), 'flags', 36),
        (patched(37, b'\0'), 'run_count', 37),
        (patched(38, b'\x06'), 'run_start', 38),
        (patched(39, b'\x07'), 'run_length', 39),
        (patched(58, b'\x08\0'), 'section_boundary', 68),
        (patched(76, b'\x05\0'), 'section_boundary', 82),
        (patched(8, struct.pack('<I', 8705)), 'section_size', 8),
        (patched(12, struct.pack('<I', 524289)), 'section_size', 12),
    ]


class CodecTests(unittest.TestCase):
    def test_golden_all_splits_and_truncations(self):
        expected = read_text(io.BytesIO(TEXT))
        self.assertEqual(len(GOLD), 86)
        for split in range(len(GOLD) + 1):
            decoder = Decoder()
            self.assertIsNone(decoder.feed(GOLD[:split]))
            self.assertIsNone(decoder.feed(GOLD[split:]))
            self.assertEqual(decoder.finish(), expected)
            with self.assertRaisesRegex(ACLError, 'decoder_terminal'):
                decoder.finish()
            if split < len(GOLD):
                decoder.reset()
                decoder.feed(GOLD[:split])
                with self.assertRaises(ACLError) as error:
                    decoder.finish()
                self.assertEqual((error.exception.category, error.exception.offset), ('truncated', split))
        class ShortSink(io.BytesIO):
            def write(self, data):
                return super().write(data[:1])
        sink = ShortSink()
        encode(expected, sink)
        self.assertEqual(sink.getvalue(), GOLD)
        with self.assertRaisesRegex(ACLError, 'write_progress'):
            encode(expected, type('Sink', (), {'write': lambda self, data: 0})())

    def test_golden_oracle_and_interleaved_instances(self):
        a, b = Decoder(), Decoder()
        for byte in GOLD:
            a.feed(bytes((byte,)))
            b.feed(bytes((byte,)))
        bundle = a.finish()
        self.assertEqual(b.finish(), bundle)
        raw = [(obj.parent, obj.shield, obj.aces) for obj in bundle.objects]
        for target, (allowed, origins) in enumerate([
            (2, [[0, 0], [0, 1], None, None, None]),
            (15, [[1, 0], [0, 1], [0, 2], [0, 3], None]),
            (10, [[0, 0], [0, 1], None, [0, 3], None]),
            (0, [None] * 5),
        ]):
            decision = decide(bundle, target, 31, [0, 1])
            self.assertEqual(decision, {'allowed': allowed, 'denied': 31 ^ allowed, 'bits': [
                [bit, int(bool(allowed & (1 << bit))), origin] for bit, origin in enumerate(origins)]})
            for token in ([], [0], [1], [0, 1]):
                for mask in range(64):
                    self.assertEqual((derive(bundle, target), decide(bundle, target, mask, token)),
                                     oracle(raw, target, mask, token))

    def test_binary_failures_partition_and_reset(self):
        for packet, category, offset in bad_packets():
            for split in range(len(packet) + 1):
                decoder = Decoder()
                with self.assertRaises(ACLError) as error:
                    decoder.feed(packet[:split])
                    decoder.feed(packet[split:])
                    decoder.finish()
                self.assertEqual((error.exception.category, error.exception.offset), (category, offset))
                with self.assertRaisesRegex(ACLError, 'decoder_terminal'):
                    decoder.feed(b'')
                decoder.reset()
                decoder.feed(GOLD)
                self.assertEqual(len(decoder.finish().objects), 4)

    def test_limits_forward_references_and_shield(self):
        ace = (0, 1, 7, 0b010101)
        bundle = Bundle(('alice',), (Object(2, 0, ()), Object(2, 0, ()),
                                       Object(3, 1, (ace, ace)), Object(None, 0, ((0, 0, 3, 63),))))
        sink = io.BytesIO()
        encode(bundle, sink)
        self.assertEqual(decode_stream(io.BytesIO(sink.getvalue())), bundle)
        self.assertEqual(derive(bundle, 0), [[0, 1, 3, 21, [2, 0]], [0, 1, 3, 21, [2, 1]]])
        empty = io.BytesIO()
        encode(Bundle((), ()), empty)
        self.assertEqual(decode_stream(io.BytesIO(empty.getvalue())), Bundle((), ()))
        for mask, token in [(64, []), (0, [9]), (0, [0, 0])]:
            with self.assertRaises(ACLError):
                decide(bundle, 0, mask, token)
        payload = b''.join(struct.pack('<HHBB', 4, i + 1 if i < 32 else 65535, 1, 0)
                           for i in range(33))
        frame = struct.pack('<4sHHII', b'ACL1', 0, 33, 0, len(payload)) + payload
        with self.assertRaisesRegex(ACLError, 'parent_depth.*object=32'):
            decode_stream(io.BytesIO(frame + struct.pack('<I', zlib.crc32(frame))))

    def test_text_boundaries(self):
        for data, category in [
            (b'["subjects",[[["alice"]]]]\n', 'text_depth'),
            (b'["subjects",["alice","alice"]]\n', 'subject_order'),
            (TEXT + b'["object",100000,0,[]]\n', 'text_integer'),
            (TEXT + b'["object",null,true,[]]\n', 'text_token'),
            (TEXT + b'["object",null,0.0,[]]\n', 'text_token'),
            (TEXT + b'["object",null,{},[]]\n', 'text_token'),
            (TEXT + b'["object",null,0,[],0]\n', 'object_shape'),
            (b'\xef\xbb\xbf' + TEXT, 'text_token'),
            (b'\n' + TEXT, 'text_shape'),
            (TEXT[:-1], 'truncated'),
            (b' ' * 16384 + b'\n', 'line_size'),
        ]:
            with self.subTest(category=category), self.assertRaisesRegex(ACLError, category):
                read_text(io.BytesIO(data))


class FileTests(unittest.TestCase):
    def test_stdin_real_short_reads(self):
        code = """
import os, sys
from acl_inheritance_descriptors.__main__ import run
source = sys.stdin.buffer
class Observed:
    def read(self, size):
        return self.read1(size)
    def read1(self, size):
        chunk = source.read1(size)
        if chunk:
            os.write(int(sys.argv[1]), bytes([len(chunk)]))
        return chunk
sys.stdin = type('Stdin', (), {'buffer': Observed()})()
raise SystemExit(run(['verify', '-']))
"""
        read_fd, write_fd = os.pipe()
        try:
            with subprocess.Popen([PYTHON, '-B', '-c', code, str(write_fd)], pass_fds=(write_fd,),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, bufsize=0) as child:
                try:
                    for byte in GOLD:
                        child.stdin.write(bytes((byte,)))
                        self.assertTrue(select.select([read_fd], [], [], 5)[0])
                        self.assertEqual(os.read(read_fd, 1), b'\x01')
                    self.assertIsNone(child.poll())
                    child.stdin.close()
                    child.stdin = None
                    stdout, stderr = child.communicate(timeout=5)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate(timeout=5)
            self.assertEqual((child.returncode, stderr, json.loads(stdout)), (0, b'', {'subjects': 2, 'objects': 4}))
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_stdin_deadline_without_eof(self):
        code = ('from acl_inheritance_descriptors.__main__ import run; '
                'raise SystemExit(run(["verify", "-"], deadline=0.2))')
        with subprocess.Popen([PYTHON, '-B', '-c', code], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                self.assertEqual(child.wait(timeout=5), 1)
                self.assertEqual(child.stdout.read(), b'')
                self.assertEqual(child.stderr.read(), b'deadline\n')
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    def test_cli_failure_preserves_output(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory, 'out')
            target.write_bytes(b'old')
            for packet, category, _ in bad_packets():
                result = subprocess.run(CLI + ['decode', '-', '-o', str(target)], input=packet,
                                        capture_output=True, timeout=10)
                self.assertEqual((result.returncode, result.stdout, target.read_bytes()), (1, b'', b'old'))
                self.assertTrue(result.stderr.startswith(category.encode()), result.stderr)
            for mode, data in [('decode', GOLD[:-1]), ('encode', b'["subjects",[[["alice"]]]]\n')]:
                result = subprocess.run(CLI + [mode, '-', '-o', str(target)], input=data,
                                        capture_output=True, timeout=10)
                self.assertEqual((result.returncode, result.stdout, target.read_bytes()), (1, b'', b'old'))
            source = Path(directory, 'source')
            source.write_bytes(GOLD)
            link = Path(directory, 'link')
            link.symlink_to(source)
            hardlink = Path(directory, 'hardlink')
            os.link(source, hardlink)
            for out, diagnostic in [(link, b'target_type'), (hardlink, b'same_file')]:
                result = subprocess.run(CLI + ['decode', str(source), '-o', str(out)],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(result.stderr.startswith(diagnostic), result.stderr)
            self.assertEqual(source.read_bytes(), GOLD)

    def test_publication_unconfirmed_after_directory_sync_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory, 'out')
            with patch('acl_inheritance_descriptors.files.os.fsync', side_effect=[None, OSError('sync')]):
                with self.assertRaisesRegex(ACLError, 'publication_unconfirmed'):
                    publish(destination, None, lambda sink: sink.write(b'new'))
            self.assertEqual(destination.read_bytes(), b'new')

    def test_sigkill_both_commands_and_contention(self):
        for mode, data, expected in [('encode', TEXT, GOLD), ('decode', GOLD, TEXT)]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                source, target = Path(directory, 'in'), Path(directory, 'out')
                source.write_bytes(data)
                target.write_bytes(b'old')
                argv = [mode, str(source), '-o', str(target)]
                ready_r, ready_w = os.pipe()
                hold_r, hold_w = os.pipe()
                try:
                    with subprocess.Popen([PYTHON, '-B', '-c', BARRIER, str(ready_w), str(hold_r), *argv],
                                          pass_fds=(ready_w, hold_r), stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE) as child:
                        try:
                            self.assertTrue(select.select([ready_r], [], [], 10)[0])
                            self.assertEqual(os.read(ready_r, 1), b'1')
                            [stale] = Path(directory).glob('.acl1-*.tmp')
                            self.assertEqual(stale.read_bytes(), expected)
                            self.assertEqual(target.read_bytes(), b'old')
                            busy = subprocess.run(CLI + argv, capture_output=True, timeout=5)
                            self.assertEqual((busy.returncode, busy.stderr), (1, b'target_busy\n'))
                        finally:
                            child.kill()
                            stdout, stderr = child.communicate(timeout=5)
                        self.assertEqual((child.returncode, stdout, stderr), (-signal.SIGKILL, b'', b''))
                    self.assertEqual(target.read_bytes(), b'old')
                    self.assertTrue(stale.is_file())
                    rerun = subprocess.run(CLI + argv, capture_output=True, timeout=10)
                    self.assertEqual(rerun.returncode, 0, rerun.stderr)
                    self.assertEqual(target.read_bytes(), expected)
                    self.assertFalse(stale.exists())
                finally:
                    for fd in (ready_r, ready_w, hold_r, hold_w):
                        os.close(fd)
