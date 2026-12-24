"""Start all five stages from the VS Code terminal."""
from argparse import ArgumentParser
import os
import sys
from getpass import getpass
from vulnlab.web import create_app

if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--local', action='store_true', help='Start without OpenAI review or a key prompt.')
    args = parser.parse_args()
    if args.local:
        os.environ.pop('OPENAI_API_KEY', None)
    elif sys.stdin.isatty() and not os.environ.get('OPENAI_API_KEY'):
        key = getpass('OpenAI API key (Enter for local results only): ').strip()
        if key:
            os.environ['OPENAI_API_KEY'] = key
    create_app({'DEFAULT_STAGE': 1}).run(host='127.0.0.1', port=5005, debug=False)
