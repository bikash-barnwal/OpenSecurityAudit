"""`python -m opensecurityaudit`. Prefer the command `opensecurityaudit`, since Python looks for this package in the current folder first."""

import sys

if not sys.flags.safe_path:
    del sys.path[0]  # the current folder, which may be the repository under audit

from .cli import main  # noqa: E402

main()
