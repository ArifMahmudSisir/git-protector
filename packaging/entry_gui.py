import sys

from gitprotector.cli import main

sys.exit(main(["gui", *sys.argv[1:]]))
