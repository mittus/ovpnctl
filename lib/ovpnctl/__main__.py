import argparse
import sys

from . import scope


def run(argv):
    if argv and (argv[0] == "--instance" or argv[0].startswith("--instance=")):
        selector = argparse.ArgumentParser(prog="ovpnctl", add_help=False)
        selector.add_argument("--instance", type=scope.instance_name, required=True)
        end = 2 if argv[0] == "--instance" else 1
        scope.name = selector.parse_args(argv[:end]).instance
        argv = argv[end:]
    # Paths and service names are computed when the command modules are imported.
    from .cli import main

    return main(argv)


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
