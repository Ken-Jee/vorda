"""Synthetic GitLab routable tokens and Microsoft identifiable keys for the secrets corpus.

Written from the vendors' own code, independently of Vorda's: GitLab's
lib/authn/token_field/generator/routable_token.rb and Microsoft's security-utilities
(IdentifiableSecrets.cs GenerateKeyWithAppendedSignatureAndChecksum, Marvin.Net5.cs). Both were
checked against the vendors' literal test fixtures before use (counts only, no value kept).
"""
import base64, zlib

B36 = "0123456789abcdefghijklmnopqrstuvwxyz"
M32 = 0xFFFFFFFF


def radix36(n, width=0):
    out = ""
    while n:
        n, r = divmod(n, 36)
        out = B36[r] + out
    return (out or "0").rjust(width, "0")


def gitlab(rng, prefix="glpat-", versioned=True):
    """prefix + base64url payload + ".01." (GitLab 18+; "." with routing first before) + length + CRC."""
    routing = f"c:1\no:1\nu:{radix36(rng.randrange(1, 36 ** 6))}".encode()
    random = rng.randbytes(16)
    raw = random + routing + bytes([len(routing)]) if versioned else routing + random + bytes([16])
    b64 = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    body = f"{prefix}{b64}{'.01.' if versioned else '.'}{radix36(len(b64), 2)}"
    return body + radix36(zlib.crc32(body.encode()) & M32, 7)


def gitlab_valid(token, prefix_len):
    """The CRC over everything before it, and a length field no longer than the payload."""
    body, crc = token[:-7], token[-7:]
    length = int(body[-2:], 36) if body[-2:].isalnum() and body[-2:] == body[-2:].lower() else -1
    payload = token[prefix_len:].split(".")[0]
    return radix36(zlib.crc32(body.encode()) & M32, 7) == crc and 27 <= length <= len(payload)


def _rotl(x, r):
    return ((x << r) | (x >> (32 - r))) & M32


def marvin32(data, seed):
    p0, p1 = seed & M32, seed >> 32

    def block(p0, p1):
        p1 ^= p0
        p0 = (_rotl(p0, 20) + p1) & M32
        p1 = _rotl(p1, 9) ^ p0
        p0 = (_rotl(p0, 27) + p1) & M32
        return p0, _rotl(p1, 19)

    whole = len(data) - len(data) % 4
    for i in range(0, whole, 4):
        p0 = (p0 + int.from_bytes(data[i:i + 4], "little")) & M32
        p0, p1 = block(p0, p1)
    tail = data[whole:]
    p0 = (p0 + ((0x80 << (8 * len(tail))) | int.from_bytes(tail, "little"))) & M32
    p0, p1 = block(*block(p0, p1))
    return p0 ^ p1


# Signature, key bytes, URL-safe, service name, one seed of the service (Microsoft's ChecksumSeeds).
AZURE = [
    ("+ASt", 64, False, "storage account", "Default0"),
    ("ACDb", 64, False, "Cosmos DB", "MastRW00"),
    ("APIM", 64, False, "API Management", "Tenant00"),
    ("+ASb", 32, False, "Service Bus", "Send0000"),
    ("+AEh", 32, False, "Event Hubs", "Listen00"),
    ("AIoT", 32, False, "IoT Hub", "IoTHub00"),
    ("AzCa", 32, False, "Cache for Redis", "Access00"),
    ("AzFu", 40, True, "Functions", "Functi00"),
    ("AzSe", 39, True, "AI Search", "Query000"),
    ("+ACR", 39, False, "Container Registry", "ACRDflt0"),
]


def azure(rng, length, signature, seed, url_safe):
    """Random bytes, the signature placed at its fixed offset, Marvin32 of the rest little-endian."""
    sig = base64.b64decode(signature)
    padding = ((length - 7) * 8) % 6
    mask = {2: 0xFCFFFFFF, 4: 0xF0FFFFFF}.get(padding, M32)
    while True:
        key = bytearray(rng.randbytes(length))
        value = ((key[length - 8] << 24) & mask) | (sig[0] << (16 + padding)) | (sig[1] << (8 + padding)) | (sig[2] << padding)
        key[length - 8:length - 4] = value.to_bytes(4, "big")
        key[length - 4:] = marvin32(bytes(key[:length - 4]), int.from_bytes(seed.encode(), "big")).to_bytes(4, "little")
        text = (base64.urlsafe_b64encode if url_safe else base64.b64encode)(bytes(key)).decode()
        # Microsoft's Search detector reads base62 only.
        if signature != "AzSe" or text.isalnum():
            return text


def azure_valid(text, seed, url_safe=False):
    try:
        key = (base64.urlsafe_b64decode if url_safe else base64.b64decode)(text)
    except ValueError:
        return False
    return marvin32(key[:-4], int.from_bytes(seed.encode(), "big")).to_bytes(4, "little") == key[-4:]
