"""ACL1 binary codec and ordered discretionary access decisions."""
from dataclasses import dataclass
import re
import struct
import zlib

CHUNK = 65536
TEXT_LIMIT = 4 * 1024 * 1024
SUBJECT_BYTES = 8704
OBJECT_BYTES = 512 * 1024
ACE_LIMIT = 32768
NAME = re.compile(r'[a-z][a-z0-9_-]{0,31}', re.ASCII)
HEADER = struct.Struct('<4sHHII')


class ACLError(ValueError):
    def __init__(self, category, offset=None, object_id=None):
        self.category = category
        self.offset = offset
        self.object_id = object_id
        message = category
        if offset is not None:
            message += f' offset={offset}'
        if object_id is not None:
            message += f' object={object_id}'
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class Object:
    parent: int | None
    shield: int
    aces: tuple


@dataclass(frozen=True, slots=True)
class Bundle:
    subjects: tuple
    objects: tuple

    def __post_init__(self):
        validate(self)


def require(condition, category, offset=None, object_id=None):
    if not condition:
        raise ACLError(category, offset, object_id)


def uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def flags_valid(flags):
    return uint(flags, 7) and (flags < 2 or bool(flags & 1))


def prefix(left, right):
    for index, (a, b) in enumerate(zip(left, right)):
        if a != b:
            return index
    return min(len(left), len(right))


def graph(objects, offsets=None):
    depths = [0] * len(objects)

    def check(condition, category, index):
        require(condition, category, None if offsets is None else offsets[index], index)

    for index, obj in enumerate(objects):
        check(obj.parent is None or uint(obj.parent, len(objects) - 1), 'parent_reference', index)
    for index in range(len(objects)):
        path = []
        seen = set()
        node = index
        while node is not None and not depths[node]:
            check(node not in seen, 'parent_cycle', node)
            check(len(path) < 32, 'parent_depth', node)
            seen.add(node)
            path.append(node)
            node = objects[node].parent
        depth = 0 if node is None else depths[node]
        for node in reversed(path):
            depth += 1
            check(depth <= 32, 'parent_depth', node)
            depths[node] = depth


def validate_subject(name, previous, offset=None):
    require(isinstance(name, str) and NAME.fullmatch(name), 'subject_name', offset)
    require(name > previous, 'subject_order', offset)


def validate_ace(ace, count, offsets=(None,) * 4):
    require(isinstance(ace, (list, tuple)) and len(ace) == 4, 'ace_shape', offsets[0])
    subject, effect, flags, mask = ace
    require(uint(subject, count - 1), 'subject_reference', offsets[0])
    require(uint(effect, 1), 'effect', offsets[1])
    require(flags_valid(flags), 'flags', offsets[2])
    require(uint(mask, 63) and mask != 0, 'rights', offsets[3])


def validate(bundle):
    require(type(bundle) is Bundle and type(bundle.subjects) is tuple and
            type(bundle.objects) is tuple, 'bundle_shape')
    require(len(bundle.subjects) <= 256 and len(bundle.objects) <= 1024, 'count')
    previous = ''
    for name in bundle.subjects:
        validate_subject(name, previous)
        previous = name
    total = 0
    for obj in bundle.objects:
        require(type(obj) is Object and type(obj.aces) is tuple, 'object_shape')
        require(uint(obj.shield, 1), 'shield')
        total += len(obj.aces)
        require(len(obj.aces) <= 64 and total <= ACE_LIMIT, 'ace_count')
        for ace in obj.aces:
            require(type(ace) is tuple, 'ace_shape')
            validate_ace(ace, len(bundle.subjects))
    graph(bundle.objects)


def runs(mask):
    bit = 0
    while bit < 6:
        if mask & (1 << bit):
            start = bit
            while bit < 6 and mask & (1 << bit):
                bit += 1
            yield start, bit - start
        else:
            bit += 1


def write_all(sink, data):
    view = memoryview(data)
    while view:
        written = sink.write(view[:CHUNK])
        require(uint(written, min(len(view), CHUNK)) and written > 0, 'write_progress')
        view = view[written:]


def encode(bundle, sink):
    validate(bundle)
    subjects = []
    previous = ''
    for name in bundle.subjects:
        shared = prefix(previous, name)
        suffix = name[shared:].encode('ascii')
        subjects.append(bytes((shared, len(suffix))) + suffix)
        previous = name
    sizes = [4 + sum(4 + 2 * sum(1 for _ in runs(ace[3])) for ace in obj.aces)
             for obj in bundle.objects]
    subject_size = sum(map(len, subjects))
    object_size = sum(sizes) + 2 * len(sizes)
    require(subject_size <= SUBJECT_BYTES and object_size <= OBJECT_BYTES, 'section_size')
    crc = 0

    def emit(data):
        nonlocal crc
        write_all(sink, data)
        crc = zlib.crc32(data, crc)

    emit(HEADER.pack(b'ACL1', len(subjects), len(sizes), subject_size, object_size))
    for data in subjects:
        emit(data)
    for obj, size in zip(bundle.objects, sizes):
        record = bytearray(struct.pack('<HHBB', size, 65535 if obj.parent is None else obj.parent,
                                       obj.shield, len(obj.aces)))
        for subject, effect, flags, mask in obj.aces:
            intervals = tuple(runs(mask))
            record.extend((subject, effect, flags, len(intervals)))
            for start, length in intervals:
                record.extend((start, length))
        emit(record)
    write_all(sink, struct.pack('<I', crc))


class Decoder:
    """Incremental parser. A bundle is delivered only by a successful finish()."""

    def __init__(self):
        self.reset()

    def reset(self):
        self._offset = 0
        self._crc = 0
        self._partial = bytearray()
        self._bundle = None
        self._state = 'active'
        self._parser = self._parse()
        self._needed, self._covered = next(self._parser)

    def _field(self, size, end, covered=True):
        require(self._offset + size <= end, 'section_boundary', end)
        return (yield size, covered)

    def _parse(self):
        # Read the magic independently so an immediately invalid prefix is diagnosed
        # identically regardless of how much later input the caller supplies.
        magic = yield from self._field(4, 16)
        require(magic == b'ACL1', 'magic', 0)
        subjects_count = int.from_bytes((yield from self._field(2, 16)), 'little')
        require(subjects_count <= 256, 'count', 4)
        objects_count = int.from_bytes((yield from self._field(2, 16)), 'little')
        require(objects_count <= 1024, 'count', 6)
        subject_size = int.from_bytes((yield from self._field(4, 16)), 'little')
        require(subject_size <= SUBJECT_BYTES, 'section_size', 8)
        object_size = int.from_bytes((yield from self._field(4, 16)), 'little')
        require(object_size <= OBJECT_BYTES, 'section_size', 12)
        subject_end = 16 + subject_size
        object_end = subject_end + object_size
        subjects = []
        previous = b''
        for _ in range(subjects_count):
            start = self._offset
            shared = (yield from self._field(1, subject_end))[0]
            require(shared <= len(previous), 'subject_prefix', start)
            count = (yield from self._field(1, subject_end))[0]
            require(0 < count <= 32 - shared, 'subject_suffix', start + 1)
            name = previous[:shared] + (yield from self._field(count, subject_end))
            require(prefix(name, previous) == shared, 'subject_prefix', start)
            require(name.isascii(), 'subject_name', start + 2)
            validate_subject(name.decode('ascii'), previous.decode('ascii'), start + 2)
            subjects.append(name.decode('ascii'))
            previous = name
        require(self._offset == subject_end, 'section_remainder', self._offset)
        objects = []
        parent_offsets = []
        total = 0
        for _ in range(objects_count):
            start = self._offset
            size = int.from_bytes((yield from self._field(2, object_end)), 'little')
            require(4 <= size <= 644, 'record_size', start)
            end = self._offset + size
            require(end <= object_end, 'section_boundary', object_end)
            parent_offsets.append(self._offset)
            parent = int.from_bytes((yield from self._field(2, end)), 'little')
            shield = (yield from self._field(1, end))[0]
            require(shield <= 1, 'shield', start + 4)
            count = (yield from self._field(1, end))[0]
            total += count
            require(count <= 64 and total <= ACE_LIMIT, 'ace_count', start + 5)
            require(count * 6 <= end - self._offset, 'section_boundary', end)
            aces = []
            for _ in range(count):
                at = self._offset
                subject = (yield from self._field(1, end))[0]
                require(subject < subjects_count, 'subject_reference', at)
                effect = (yield from self._field(1, end))[0]
                require(effect <= 1, 'effect', at + 1)
                flags = (yield from self._field(1, end))[0]
                require(flags_valid(flags), 'flags', at + 2)
                run_count = (yield from self._field(1, end))[0]
                require(1 <= run_count <= 3, 'run_count', at + 3)
                require(run_count * 2 <= end - self._offset, 'section_boundary', end)
                mask = 0
                previous_end = -1
                for _ in range(run_count):
                    at = self._offset
                    bit = (yield from self._field(1, end))[0]
                    require(previous_end < bit < 6, 'run_start', at)
                    length = (yield from self._field(1, end))[0]
                    require(0 < length <= 6 - bit, 'run_length', at + 1)
                    mask |= ((1 << length) - 1) << bit
                    previous_end = bit + length
                aces.append((subject, effect, flags, mask))
            require(self._offset == end, 'section_remainder', self._offset)
            objects.append(Object(None if parent == 65535 else parent, shield, tuple(aces)))
        require(self._offset == object_end, 'section_remainder', self._offset)
        crc = yield from self._field(4, object_end + 4, False)
        require(int.from_bytes(crc, 'little') == self._crc, 'checksum', object_end)
        graph(objects, parent_offsets)
        return Bundle(tuple(subjects), tuple(objects))

    def _fail(self):
        self._state = 'terminal'
        self._parser.close()
        self._partial.clear()
        self._bundle = None

    def feed(self, data):
        require(self._state == 'active', 'decoder_terminal')
        try:
            view = memoryview(data).cast('B')
            index = 0
            while index < len(view):
                require(self._bundle is None, 'trailing_bytes', self._offset)
                count = min(self._needed - len(self._partial), len(view) - index)
                fragment = view[index:index + count]
                self._partial.extend(fragment)
                if self._covered:
                    self._crc = zlib.crc32(fragment, self._crc)
                self._offset += count
                index += count
                if len(self._partial) == self._needed:
                    field = bytes(self._partial)
                    self._partial.clear()
                    try:
                        self._needed, self._covered = self._parser.send(field)
                    except StopIteration as completed:
                        self._bundle = completed.value
        except BaseException:
            self._fail()
            raise

    def finish(self):
        require(self._state == 'active', 'decoder_terminal')
        bundle = self._bundle
        self._fail()
        require(bundle is not None, 'truncated', self._offset)
        return bundle


def input_chunks(source):
    read = getattr(source, 'read1', source.read)
    while True:
        chunk = read(CHUNK)
        require(chunk is not None, 'read_progress')
        if not chunk:
            return
        require(len(chunk) <= CHUNK, 'read_size')
        yield chunk


def decode_stream(source):
    decoder = Decoder()
    for chunk in input_chunks(source):
        decoder.feed(chunk)
    return decoder.finish()


def _derive(bundle, object_id):
    require(uint(object_id, len(bundle.objects) - 1), 'object_id')
    chain = []
    node = object_id
    while node is not None:
        chain.append(node)
        node = bundle.objects[node].parent
    effective = []
    for node in reversed(chain):
        obj = bundle.objects[node]
        current = [[*ace, [node, index]] for index, ace in enumerate(obj.aces)]
        if not obj.shield:
            for subject, effect, flags, mask, origin in effective:
                if flags & 1:
                    require(len(current) < 2048, 'effective_count')
                    current.append([subject, effect, flags & 3 if flags & 2 else 0, mask, origin])
        effective = current
    return effective


def derive(bundle, object_id):
    """Derive from a validated immutable bundle."""
    return _derive(bundle, object_id)


def decide(bundle, object_id, mask, subjects):
    """Decide from a validated immutable bundle and bounded token iterable."""
    require(uint(mask, 63), 'rights')
    token = set()
    for subject in subjects:
        require(len(token) < 256 and uint(subject, len(bundle.subjects) - 1)
                and subject not in token, 'token')
        token.add(subject)
    effective = _derive(bundle, object_id)
    pending = mask
    allowed = 0
    decisions = {}
    for subject, effect, flags, rights, origin in effective:
        if not pending:
            break
        if flags & 4 or subject not in token:
            continue
        hit = pending & rights
        pending ^= hit
        if effect:
            allowed |= hit
        while hit:
            bit = hit & -hit
            decisions[bit.bit_length() - 1] = (effect, origin)
            hit ^= bit
    return {'allowed': allowed, 'denied': mask ^ allowed,
            'bits': [[bit, *decisions.get(bit, (0, None))] for bit in range(6) if mask & (1 << bit)]}
