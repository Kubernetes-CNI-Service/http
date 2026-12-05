"""Pinned historical ProjectPointer and B5 U2/U6 data; no Git or executable restore."""
import base64
from contextlib import ExitStack
import hashlib
import io
import os
from pathlib import Path
import stat
import zlib

ROOT = Path(__file__).resolve().parents[2]

# Independently reviewed D67-O10 B splice, not taken from the inverse subject.
D7_OFFSET = 55588
D7_ANCHOR = b'    # Publisher-owned pointers to the latest complete release (R-016 \xc2\xa73.4).\n'
D7_ROW = (b'    SetupLinkSpec("infiniband/bringup/xdr-initial-setup/latest_yaml", "ztp/config/nvos/latest_yaml", "dir",\n'
          b'                  "optional", writer="setup", base="repository"),\n')


class HistoricalProjectPointerData:
    # Exact pre-A6 vector from the passing eb67f08 test; only project_contract.py
    # uses the earlier historical preimage that this test already read.
    OLD_WHOLE_COMMIT = 'eb67f0843f3de26b6bf94ef44e0b582de9948f50'
    OLD_PROJECT_COMMIT = '50ad1700c5e5675a06c413aa699c7c0e72803289'
    OLD_WHOLE_PATHS = (
        'tools/_package_common.py', 'tools/project_contract.py',
        'tools/ssh_key_preparation.py', 'tools/ib_bringup_runtime_guard.py',
        'tools/ibsw_upgrade_contract.py', 'tools/ibsw_upgrade_inputs.py',
        'tools/ibsw_upgrade_driver.py', 'tools/ibsw_upgrade_schedule.py',
        'tools/ibsw_upgrade_component.py', 'tools/ibsw_upgrade_observer.py',
        'tools/ibsw_upgrade_executor.py', 'tools/ibsw_upgrade_access.py',
        'tools/ibsw_upgrade_pipeline.py', 'tools/ibsw_upgrade_scp.py',
        'infiniband/bringup/xdr-upgrade/upgrade.py',
        'infiniband/bringup/xdr-upgrade/upgrade.sh',
        'infiniband/bringup/xdr-upgrade/upgrade-component.sh',
        'infiniband/bringup/xdr-upgrade/upgrade-owned-runner.sh',
        'infiniband/bringup/xdr-upgrade/requirements.txt',
    )
    OLD_WHOLE_MAP_SHA256 = 'f870de531c9c5f6ba0d987897f9503a6ded741de1a303988ced863ff02ba3684'
    EXTRACTION_PROJECT_COMMIT = '7b1b18a5f87076c032007d1da3273bccc04f3f99'
    EXTRACTION_ROW = 'v314-project-contract'
    FIXTURE_NAME = 'ibsw-a6-project-pointer-data.v1.txt'
    FIXTURE_BYTES = 466941
    FIXTURE_SHA256 = 'a01dc1d5d7e707b6d4f9b2f8bf50f2c5b724a56c87b10e24cd7ab86e56e4554d'
    PACKET_HEADER = b'A6_PROJECT_POINTER_DATA_V1\n'
    PACKET_BYTES = 1478508
    PACKET_SHA256 = 'd07e6373356e12f5aecf303ed8d3defbe2406dfc92ad7132bfedf77acabaaa73'
    OLD_PROJECT_SHA256 = '100c0b0f19b70d46ac89b1be2f82411f894421062c49b7926e7d2efb35b3cefd'
    EXTRACTION_PROJECT_SHA256 = 'b8410d455c55c9664bb3cb873dd9ff690e03cbfbc0f771e1dc76cf7c9b3ef89d'
    # B5 cab50797159f178ebf572c1c863ca56d2978ae76 and public v3.1.6
    # aa17bfeb95a9303ad765e0ac42c263d1d2cc2951 have all twenty same blobs.
    B5_D7_PROJECT_SHA256 = 'e3225c8152b38855d59f4e15033ff3f16395565030b6075cab13221ceacf32a7'
    B5_POINTER_PATH = 'tools/project_pointer.py'
    B5_POINTER_BYTES = 10614
    B5_POINTER_SHA256 = 'aa2c3ad58d383327d32e61376de1cdb32dc7456fdc339650634c209f87ee9419'
    # Git blob c3c41413e46312c417d04cdfc4a3758aa6cb4064, zlib 9 + Base64
    # 76-column LF wrapping, deliberately separate from the fixed old packet.
    B5_POINTER_FIXTURE = ('ibsw-a6-historical-project-pointer.v1.txt', 4163,
                          '89842b65c9d53efaa0a23c042f96b002ed7034b4f44836c654268c1abdecd753')
    B5_MAP_SHA256 = '6690d51bb8d4bc975cf4d3344cc608009c75d30cdd1e2ee0ef8dbb91bbc0e419'

    @classmethod
    def _read_historical_fixture(cls, *, pointer=False):
        # Use a held, no-follow chain from the filesystem root, not a resolved
        # leaf path that permits an alternate fixture directory or executable.
        def identity(entry):
            return entry.st_dev, entry.st_ino, entry.st_mode

        def snapshot(entry):
            return identity(entry), entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns

        name, size, digest = (cls.B5_POINTER_FIXTURE if pointer
                              else (cls.FIXTURE_NAME, cls.FIXTURE_BYTES, cls.FIXTURE_SHA256))
        # Directory FDs anchor openat and inode checks; directory listing is not needed.
        flags = getattr(os, 'O_SEARCH', os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
        with ExitStack() as held:
            parent = os.open(ROOT.anchor, flags)
            held.callback(os.close, parent)
            chain = []
            for part in (*ROOT.parts[1:], 'test_cases', 'fixtures'):
                child = os.open(part, flags, dir_fd=parent)
                held.callback(os.close, child)
                chain.append((parent, part, child))
                parent = child
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            held.callback(os.close, fd)
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_mode & 0o111
                    or before.st_size != size):
                raise AssertionError('historical project-pointer fixture type or size changed')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                encoded = stream.read(size + 1)
            if (snapshot(os.fstat(fd)) != snapshot(before)
                    or snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False))
                    != snapshot(before)
                    or any(identity(os.stat(name, dir_fd=directory, follow_symlinks=False))
                           != identity(os.fstat(child)) for directory, name, child in reversed(chain))):
                raise AssertionError('historical project-pointer fixture changed during read')
        if len(encoded) != size or hashlib.sha256(encoded).hexdigest() != digest:
            raise AssertionError('historical project-pointer fixture bytes changed')
        return encoded

    @classmethod
    def _portable_historical_sources(cls):
        # Offline provenance only: append, in OLD_WHOLE_PATHS order, each
        # fixed Git blob from OLD_WHOLE_COMMIT (OLD_PROJECT_COMMIT for the
        # contract), then the .4 EXTRACTION_PROJECT_COMMIT contract. A row
        # is name<TAB>Git blob id<TAB>byte count<TAB>SHA-256<LF>, followed by
        # exactly the data bytes and LF. Prefix PACKET_HEADER; zlib level 9
        # and Base64 76-column LF wrapping produce the inert tracked text.
        packed = base64.b64decode(cls._read_historical_fixture().replace(b'\n', b''), validate=True)
        decoder = zlib.decompressobj()
        packet = decoder.decompress(packed, cls.PACKET_BYTES + 1)
        if (len(packet) != cls.PACKET_BYTES or not decoder.eof or decoder.unused_data
                or decoder.unconsumed_tail or hashlib.sha256(packet).hexdigest() != cls.PACKET_SHA256):
            raise AssertionError('historical project-pointer packet framing changed')
        files = {}
        witness = hashlib.sha256()
        with io.BytesIO(packet) as stream:
            if stream.read(len(cls.PACKET_HEADER)) != cls.PACKET_HEADER:
                raise AssertionError('wrong historical project-pointer packet version')
            for path in (*cls.OLD_WHOLE_PATHS, cls.EXTRACTION_ROW):
                header = stream.readline(256)
                fields = header[:-1].split(b'\t')
                if not header.endswith(b'\n') or len(fields) != 4 or fields[0] != path.encode('ascii'):
                    raise AssertionError(f'unexpected historical project-pointer row: {path}')
                _, blob, size_text, sha = fields
                if not (1 <= len(size_text) <= 6 and size_text.isdigit() and not size_text.startswith(b'0')):
                    raise AssertionError(f'invalid historical project-pointer size: {path}')
                size = int(size_text)
                payload = stream.read(size)
                # Git's historical SHA-1 object name is checked in addition
                # to the reviewed SHA-256 witnesses; it is not a trust pin.
                digest = hashlib.sha1(b'blob ' + size_text + b'\0' + payload, usedforsecurity=False)
                if (len(payload) != size or stream.read(1) != b'\n'
                        or digest.hexdigest().encode('ascii') != blob
                        or hashlib.sha256(payload).hexdigest().encode('ascii') != sha):
                    raise AssertionError(f'historical project-pointer blob changed: {path}')
                if path != cls.EXTRACTION_ROW:
                    witness.update(header)
                files[path] = payload
            if stream.read(1) != b'' or witness.hexdigest() != cls.OLD_WHOLE_MAP_SHA256:
                raise AssertionError('historical path/blob/size/SHA-256 map changed')
        if (hashlib.sha256(files['tools/project_contract.py']).hexdigest() != cls.OLD_PROJECT_SHA256
                or hashlib.sha256(files[cls.EXTRACTION_ROW]).hexdigest() != cls.EXTRACTION_PROJECT_SHA256):
            raise AssertionError('historical project contract SHA-256 changed')
        return files

    @classmethod
    def b5_u2_u6_source_vector(cls):
        """The former 19 pins plus then-live pointer; immutable historical DATA only."""
        files = cls._portable_historical_sources()
        baseline = files.pop(cls.EXTRACTION_ROW)
        if (len(D7_ROW) != 174 or baseline.count(D7_ANCHOR) != 1
                or baseline[D7_OFFSET:D7_OFFSET + len(D7_ANCHOR)] != D7_ANCHOR):
            raise AssertionError('historical D7 project contract splice changed')
        project = baseline[:D7_OFFSET] + D7_ROW + baseline[D7_OFFSET:]
        if hashlib.sha256(project).hexdigest() != cls.B5_D7_PROJECT_SHA256:
            raise AssertionError('historical B5 D7 project contract differs')
        files['tools/project_contract.py'] = project

        encoded = cls._read_historical_fixture(pointer=True)
        decoder = zlib.decompressobj()
        pointer = decoder.decompress(base64.b64decode(encoded.replace(b'\n', b''), validate=True),
                                     cls.B5_POINTER_BYTES + 1)
        if (len(pointer) != cls.B5_POINTER_BYTES or not decoder.eof or decoder.unused_data
                or decoder.unconsumed_tail or hashlib.sha256(pointer).hexdigest() != cls.B5_POINTER_SHA256):
            raise AssertionError('historical B5 project pointer differs')
        files[cls.B5_POINTER_PATH] = pointer

        # Independent C-sorted B5 Git path/blob/size/SHA-256 witness for the
        # exact original working-tree reads, not the inverse subject's roster.
        witness = hashlib.sha256()
        for path, payload in sorted(files.items()):
            size = str(len(payload)).encode('ascii')
            blob = hashlib.sha1(b'blob ' + size + b'\0' + payload, usedforsecurity=False).hexdigest()
            sha = hashlib.sha256(payload).hexdigest()
            witness.update(b'\t'.join((path.encode('ascii'), blob.encode('ascii'), size, sha.encode('ascii'))) + b'\n')
        if len(files) != 20 or witness.hexdigest() != cls.B5_MAP_SHA256:
            raise AssertionError('historical B5 U2/U6 whole vector differs')
        return files
