"""Start the VulnLab web application."""
from argparse import ArgumentParser
from getpass import getpass
import os
import sys

from vulnlab.web import create_app


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument(
        "--local",
        action="store_true",
        help="Start without OpenAI review or a key prompt.",
    )
    args = parser.parse_args()

    if args.local:
        os.environ.pop("OPENAI_API_KEY", None)
    elif sys.stdin.isatty() and "OPENAI_API_KEY" not in os.environ:
        if key := getpass("OpenAI API key (Enter for local results only): ").strip():
            os.environ["OPENAI_API_KEY"] = key

    app = create_app({"DEFAULT_STAGE": 1})
    app.run(host="127.0.0.1", port=5005, debug=False)


if __name__ == "__main__":
    main()
