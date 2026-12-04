"""Disposable file/PTY workflow inputs. Never read the external known-answer file."""

import ctypes
import secrets
import sys
import threading


_lock = threading.Lock()
_vector = None


def public_workflow_vector():
    """Give each caller a copy of one process-local vector; never publish reusable hashes."""
    global _vector
    with _lock:
        if _vector is None:
            # Only these synthetic tests use the role. A new interpreter gets a
            # different answer; forked test peers receive the designated role.
            role = "PUBLIC-workflow-" + secrets.token_hex(16)
            libraries = (("/opt/homebrew/opt/libxcrypt/lib/libcrypt.dylib",
                          "/usr/local/opt/libxcrypt/lib/libcrypt.dylib")
                         if sys.platform == "darwin" else ("libcrypt.so.2", "libcrypt.so.1"))
            for library in libraries:
                try:
                    lib = ctypes.CDLL(library)
                    crypt = lib.crypt
                    crypt.argtypes = (ctypes.c_char_p, ctypes.c_char_p)
                    crypt.restype = ctypes.c_char_p
                    salts = (b"$6$A4PublicSha87$", b"$y$j9T$A4PublicY87$")
                    hashes = [crypt(role.encode("ascii"), salt) for salt in salts]
                    if all(value and value.startswith(salt) and len(value) > len(salt)
                           for salt, value in zip(salts, hashes)):
                        _vector = (role, hashes[0].decode("ascii"), hashes[1].decode("ascii"))
                        break
                except (AttributeError, OSError):
                    continue
            if _vector is None:
                raise RuntimeError("FIXTURE HOLD: native SHA512/yescrypt generator unavailable")
        return dict(zip(("PASSWORD", "SHA512", "YESCRYPT"), _vector))
