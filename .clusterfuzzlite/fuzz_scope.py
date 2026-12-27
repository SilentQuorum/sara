"""Atheris harness: the target parsers must survive arbitrary bytes."""
import sys

import atheris

with atheris.instrument_imports():
    from sara.graph import is_ip
    from sara.scope import Scope


def TestOneInput(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    Scope.normalize(text)
    Scope._malformed(text)
    is_ip(text)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
