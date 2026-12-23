import sys

if not __package__:  # started by its path, see hooks.scanner_command
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path[:] = [os.path.dirname(here)] + [p for p in sys.path if p and os.path.abspath(p) != here]

from gitprotector.cli import main  # noqa: E402

if __name__ == "__main__":  # worker processes import this file too
    sys.exit(main())
