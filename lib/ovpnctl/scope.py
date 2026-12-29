"""Select the instance before loading the command modules."""

import argparse
import re

DEFAULT = "server"
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,9}")
name = DEFAULT


def instance_name(value: str) -> str:
    if not NAME_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "instance name must be 1–10 lowercase letters, digits or hyphens, starting with a letter or digit")
    return value
