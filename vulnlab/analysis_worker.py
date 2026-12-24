# Subprocess worker: reads JSON on stdin, parses Stage 2 structure, and runs Stage 3 rules.

import json
import sys

from .common import InputError
from .stage2 import prepare_structure
from .stage3 import analyze_rules


def run_worker(raw_input: str) -> dict:
    stage = 2
    try:
        request = json.loads(raw_input)
        source = request['source']
        language = request['language']

        tree, structure = prepare_structure(source, language)
        reply = {'structure': structure}

        if request.get('run_rules', True):
            stage = 3
            reply['stage3'] = analyze_rules(source, language, tree)

        return reply
    except (InputError, RecursionError, MemoryError) as exc:
        return {'error': str(exc) or 'Source is too complex.', 'failed_stage': stage}
    except Exception:
        return {'error': 'The analysis worker stopped unexpectedly.', 'failed_stage': stage}


def main():
    reply = run_worker(sys.stdin.read())
    print(json.dumps(reply))


if __name__ == '__main__':
    main()
