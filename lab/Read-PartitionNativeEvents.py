"""Expand a partition diagnostic ledger into JSON lines with named events."""

import argparse
import collections
import hashlib
import json
import sys


FIELDS = ('operation', 'control_code', 'input', 'succeeded', 'native_error', 'output')
LEGACY = 'lossless-native-events-v1'
COMPACT = 'lossless-native-events-v2'
LOOKBEHIND = 128


def expand(stream):
    literals = collections.OrderedDict()
    last_id = 0

    def buffer(value):
        nonlocal last_id
        if isinstance(value, (str, list)):
            return list(bytes.fromhex(value) if isinstance(value, str) else bytes(value))
        if 'literal' in value:
            literal = value['literal']
            data = literal['bytes']
            data = bytes.fromhex(data) if isinstance(data, str) else bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            if literal['id'] != last_id + 1 or literal['byte_length'] != len(data) or literal['sha256'] != digest:
                raise ValueError('literal ID, length or digest differs')
            last_id = literal['id']
            literals[last_id] = (data, digest)
            if len(literals) > LOOKBEHIND:
                literals.popitem(last=False)
            return list(data)
        reference = value['ref']
        literal_id = reference['id'] if isinstance(reference, dict) else reference
        if type(literal_id) is not int or literal_id not in literals:
            raise ValueError('reference has no preceding literal in the encoder window')
        data, digest = literals[literal_id]
        if isinstance(reference, dict) and (reference['byte_length'] != len(data) or reference['sha256'] != digest):
            raise ValueError('reference length or digest differs')
        return list(data)

    for number, line in enumerate(stream, start=1):
        try:
            row = json.loads(line)
            encoding = row.get('native_buffer_encoding')
            if encoding is None or encoding == 'expanded-native-events-v1':
                yield row
                continue
            if encoding not in (LEGACY, COMPACT):
                raise ValueError(f'unknown native event encoding {encoding!r}')
            events = []
            for event in row['events']:
                if encoding == COMPACT:
                    event = dict(zip(FIELDS, event, strict=True))
                for key in ('input', 'output'):
                    event[key] = buffer(event[key])
                events.append(event)
            row['events'] = events
            row['native_buffer_encoding'] = 'expanded-native-events-v1'
            yield row
        except (ValueError, KeyError, TypeError, OverflowError) as error:
            raise ValueError(f'ledger line {number}: {error}') from error


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ledger', help='native-events.jsonl from the retained run')
    args = parser.parse_args()
    try:
        with open(args.ledger, encoding='utf-8') as source:
            for resolved in expand(source):
                print(json.dumps(resolved, separators=(',', ':')))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
