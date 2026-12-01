"""Generate only synthetic seed inputs; never read a user vault."""
from pathlib import Path
import struct

root = Path(__file__).resolve().parent / "corpus"
kdbx = root / "kdbx"
ipc = root / "ipc"
kdbx.mkdir(parents=True, exist_ok=True)
ipc.mkdir(parents=True, exist_ok=True)

for major, minor in [(3, 1), (4, 0), (4, 1)]:
    # KDBX signature and version, intentionally no encrypted payload.
    (kdbx / f"version-{major}-{minor}").write_bytes(
        struct.pack("<IIHH", 0x9AA2D903, 0xB54BFB67, minor, major)
    )

(ipc / "status").write_bytes(b'{"v":1,"id":"synthetic","op":"status","payload":{}}')
(ipc / "hello").write_bytes(
    b'{"v":1,"id":"synthetic","op":"hello","payload":{"client":"extension","contract":1}}'
)
(ipc / "invalid").write_bytes(b'{"v":2,"id":null,"op":"unknown"}')

(ipc / "response").write_bytes(
    b'{"v":1,"id":"synthetic","ok":true,"payload":{"state":"locked","vault":"synthetic"}}'
)
