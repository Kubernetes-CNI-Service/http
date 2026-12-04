"""Small Linux command stubs for the owned V2 switch test fixtures."""

# BSD mktemp can choose a per-user directory for a zero-argument call.
# Reuse the guarded explicit template in both switch test harnesses.
OWNED_MKTEMP_BODY = """
    import os, stat, sys
    args = sys.argv[1:]
    if not args:
        root = os.environ["TMPDIR"]
        info = os.lstat(root)
        if (os.path.realpath(root) != root or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
            sys.exit("simulated mktemp requires a canonical private owned TMPDIR")
        args = [os.path.join(root, "ibsw-item.XXXXXXXXXX")]
    os.execv("/usr/bin/mktemp", ["/usr/bin/mktemp", *args])
"""
