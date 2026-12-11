"""Bounded JSONL interchange for ACL1."""
import json
import re

from . import (ACE_LIMIT, ACLError, Bundle, Object, TEXT_LIMIT, graph, input_chunks,
               require, uint, validate_ace, validate_subject, write_all)

LINE_LIMIT = 16384
LEXEME = re.compile(rb'[ \t\r]+|[][ ,]|"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"|null|0|[1-9][0-9]{0,4}')


def parse_line(line, base):
    try:
        line.decode('utf-8', 'strict')
    except UnicodeDecodeError as exc:
        raise ACLError('utf8', base + exc.start) from exc
    tokens = []
    at = 0
    while at < len(line):
        match = LEXEME.match(line, at)
        require(match is not None, 'text_token', base + at)
        value = match[0]
        if value[0] not in b' \t\r':
            require(len(tokens) < 2048, 'text_tokens', base + at)
            if value.isdigit():
                require(match.end() == len(line) or line[match.end()] not in b'0123456789',
                        'text_integer', base + at)
            tokens.append((value, base + at))
        at = match.end()

    positions = {}
    index = 0

    def peek():
        return tokens[index] if index < len(tokens) else (b'', base + len(line))

    def value(path, depth):
        nonlocal index
        token, position = peek()
        positions[path] = position
        require(token not in (b'', b']', b','), 'text_shape', position)
        index += 1
        if token == b'[':
            require(depth < 3, 'text_depth', position)
            children = []
            if peek()[0] != b']':
                while True:
                    children.append(value((*path, len(children)), depth + 1))
                    if peek()[0] != b',':
                        break
                    index += 1
            closing, offset = peek()
            require(closing == b']', 'text_shape', offset)
            index += 1
            return children
        return json.loads(token)

    result = value((), 0)
    require(index == len(tokens), 'text_shape', peek()[1])
    return result, positions


def lines(source):
    base = 0
    pending = bytearray()
    for chunk in input_chunks(source):
        start = 0
        while start < len(chunk):
            end = chunk.find(b'\n', start)
            stop = len(chunk) if end < 0 else end + 1
            size = len(pending) + stop - start
            if base + LINE_LIMIT < TEXT_LIMIT:
                require(size <= LINE_LIMIT, 'line_size', base + LINE_LIMIT)
            require(base + size <= TEXT_LIMIT, 'text_size', TEXT_LIMIT)
            pending.extend(memoryview(chunk)[start:stop])
            start = stop
            if end >= 0:
                yield parse_line(pending[:-1], base)
                base += size
                pending.clear()
    require(not pending, 'truncated', base + len(pending))


def read_text(source):
    records = iter(lines(source))
    first = next(records, None)
    require(first is not None, 'truncated', 0)
    row, pos = first
    require(type(row) is list and len(row) == 2, 'subjects_shape', pos[()])
    require(row[0] == 'subjects', 'subjects_tag', pos[0,])
    require(type(row[1]) is list, 'subjects_shape', pos[1,])
    require(len(row[1]) <= 256, 'count', pos.get((1, 256)))
    previous = ''
    for index, name in enumerate(row[1]):
        validate_subject(name, previous, pos[1, index])
        previous = name
    subjects = tuple(row[1])
    objects = []
    parents = []
    total = 0
    for row, pos in records:
        require(len(objects) < 1024, 'count', pos[()])
        require(type(row) is list and len(row) == 4, 'object_shape', pos[()])
        tag, parent, shield, aces = row
        require(tag == 'object', 'object_tag', pos[0,])
        require(parent is None or uint(parent, 1023), 'parent_reference', pos[1,], len(objects))
        require(uint(shield, 1), 'shield', pos[2,])
        require(type(aces) is list, 'object_shape', pos[3,])
        require(len(aces) <= 64, 'ace_count', pos.get((3, 64)))
        require(total + len(aces) <= ACE_LIMIT, 'ace_count', pos.get((3, ACE_LIMIT - total)))
        total += len(aces)
        for index, ace in enumerate(aces):
            validate_ace(ace, len(subjects), tuple(pos.get((3, index, field), pos[3, index])
                                                   for field in range(4)))
        parents.append(pos[1,])
        objects.append(Object(parent, shield, tuple(map(tuple, aces))))
    graph(objects, parents)
    return Bundle(subjects, tuple(objects))


def write_text(bundle, sink):
    size = 0

    def emit(row):
        nonlocal size
        data = (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')
        size += len(data)
        require(size <= TEXT_LIMIT and len(data) <= LINE_LIMIT, 'output_size')
        write_all(sink, data)

    emit(['subjects', bundle.subjects])
    for obj in bundle.objects:
        emit(['object', obj.parent, obj.shield, obj.aces])
