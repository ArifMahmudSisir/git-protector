import sys

from gitprotector import workers

if __name__ == "__main__":
    workers.allow_packaged()
    from gitprotector.cli import main
    sys.exit(main(["gui", *sys.argv[1:]]))
