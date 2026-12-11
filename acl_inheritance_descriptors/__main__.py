import argparse
from contextlib import nullcontext
import json
import re
import signal
import sys

from . import ACLError, decide, decode_stream, derive, require
from .files import convert, stable_input


def number(raw):
    require(re.fullmatch(r'[0-9]{1,5}', raw) is not None, 'argument_number')
    return int(raw)


def main(argv=None, *, after_sync=None):
    parser = argparse.ArgumentParser(prog='acl_inheritance_descriptors')
    commands = parser.add_subparsers(dest='command', required=True)
    for mode in ('encode', 'decode', 'verify', 'derive', 'decide'):
        command = commands.add_parser(mode)
        command.add_argument('input')
        if mode in ('encode', 'decode'):
            command.add_argument('-o', required=True)
        if mode in ('derive', 'decide'):
            command.add_argument('object')
        if mode == 'decide':
            command.add_argument('mask')
            command.add_argument('subjects', nargs='*')
    args = parser.parse_args(argv)
    try:
        with (nullcontext(sys.stdin.buffer) if args.input == '-' else stable_input(args.input)) as source:
            if args.command in ('encode', 'decode'):
                bundle = convert(args.command, source, args.o, after_sync)
            else:
                bundle = decode_stream(source)
            result = {'subjects': len(bundle.subjects), 'objects': len(bundle.objects)}
            if args.command == 'derive':
                result = derive(bundle, number(args.object))
            if args.command == 'decide':
                require(len(args.subjects) <= 256, 'token')
                result = decide(bundle, number(args.object), number(args.mask), map(number, args.subjects))
        print(json.dumps(result, separators=(',', ':')), flush=True)
        return 0
    except ACLError as exc:
        print(exc, file=sys.stderr)
    except OSError as exc:
        print(f'io_error errno={exc.errno}', file=sys.stderr)
    return 1


def timeout(signum, frame):
    raise ACLError('deadline')


def run(argv=None, *, deadline=90):
    previous = signal.signal(signal.SIGALRM, timeout)
    signal.setitimer(signal.ITIMER_REAL, deadline)
    try:
        return main(argv)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == '__main__':
    sys.exit(run())
