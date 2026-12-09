"""Give a thin 64-bit Mach-O executable a UUID taken from its own contents.

The macOS linker's LC_UUID depends on where the build ran, so two builds of the same source in
different folders differ only in those 16 bytes (and, on arm64, in the ad-hoc code signature that
covers them). This replaces the UUID with the first 16 bytes of a SHA-256 of the file with the
UUID zeroed and the code signature data left out. If the file carries the linker's ad-hoc
signature, its page hashes are recomputed so it stays valid. Running it again changes nothing.
Usage: python3 -I macho-uuid.py FILE   (edits FILE in place and prints the new UUID)
"""
import hashlib
import struct
import sys

LC_UUID, LC_CODE_SIGNATURE = 0x1B, 0x1D

path = sys.argv[1]
with open(path, "rb") as f:
    data = bytearray(f.read())
if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
    sys.exit("macho-uuid: not a thin 64-bit Mach-O file")
ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
if 32 + sizeofcmds > len(data):
    sys.exit("macho-uuid: load commands run past the end of the file")
offset, uuid_at, end, sig_size = 32, None, len(data), 0
for _ in range(ncmds):
    cmd, size = struct.unpack_from("<II", data, offset)
    if size < 8 or offset + size > 32 + sizeofcmds:
        sys.exit("macho-uuid: malformed load command")
    if cmd == LC_UUID:
        if uuid_at is not None or size != 24:
            sys.exit("macho-uuid: unexpected LC_UUID")
        uuid_at = offset + 8
    elif cmd == LC_CODE_SIGNATURE:
        end, sig_size = struct.unpack_from("<II", data, offset + 8)
        if end + sig_size > len(data):
            sys.exit("macho-uuid: code signature past the end of the file")
    offset += size
if uuid_at is None:
    sys.exit("macho-uuid: no LC_UUID")
data[uuid_at:uuid_at + 16] = bytes(16)
uuid = bytearray(hashlib.sha256(data[:end]).digest()[:16])
uuid[6] = (uuid[6] & 0x0F) | 0x50  # mark it as an RFC 4122 name-based UUID (version bits 5)
uuid[8] = (uuid[8] & 0x3F) | 0x80
data[uuid_at:uuid_at + 16] = uuid


def resign(sig):
    """Recompute the code slot hashes of every CodeDirectory in an ad-hoc signature."""
    magic, _length, count = struct.unpack_from(">III", sig, 0)
    if magic != 0xFADE0CC0:
        sys.exit("macho-uuid: unknown code signature format")
    directories = 0
    for i in range(count):
        _slot, blob = struct.unpack_from(">II", sig, 12 + 8 * i)
        if struct.unpack_from(">I", sig, blob)[0] != 0xFADE0C02:
            continue
        if struct.unpack_from(">I", sig, blob + 12)[0] & 0x2 == 0:  # CS_ADHOC
            sys.exit("macho-uuid: signature is not ad-hoc")
        version, _flags, hash_offset, _ident, _special, slots, limit = struct.unpack_from(">IIIIIII", sig, blob + 8)
        hash_size, hash_type, _platform, page_shift = struct.unpack_from(">BBBB", sig, blob + 36)
        algorithm = {1: "sha1", 2: "sha256"}.get(hash_type)
        limit64 = struct.unpack_from(">Q", sig, blob + 56)[0] if version >= 0x20300 else 0
        page = 1 << page_shift
        if (algorithm is None or hashlib.new(algorithm).digest_size != hash_size or limit > end
                or page_shift == 0 or limit64 or slots != -(-limit // page)):
            sys.exit("macho-uuid: unsupported code directory")
        for n in range(slots):
            digest = hashlib.new(algorithm, data[n * page:min((n + 1) * page, limit)]).digest()
            at = blob + hash_offset + n * hash_size
            sig[at:at + hash_size] = digest
        directories += 1
    if not directories:
        sys.exit("macho-uuid: no code directory in the signature")


if sig_size:
    signature = data[end:end + sig_size]
    resign(signature)
    data[end:end + sig_size] = signature
with open(path, "r+b") as f:
    f.write(data)
print(uuid.hex())
