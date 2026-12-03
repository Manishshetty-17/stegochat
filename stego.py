"""Key-based LSB image steganography with mandatory passphrase encryption.

Every message is encrypted (PBKDF2-HMAC-SHA256 -> Fernet / AES-128-CBC + HMAC) and its
bits are written into the least significant bits of pseudo-random colour channels whose
positions are chosen by the secret key. Payload layout, before scattering:

    16-byte salt | 4-byte length | encrypted body (raw Fernet token bytes)

There is no fixed header or marker, so without the key the image carries no recognisable
signature: the embedded bits are indistinguishable from random noise spread over the image.
"""
import base64, hashlib, os, random, struct
from io import BytesIO
from PIL import Image
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_LEN = 16
HEADER_LEN = SALT_LEN + 4          # salt + 4-byte body length
FERNET_OVERHEAD = 57               # version(1) + timestamp(8) + IV(16) + HMAC(32)
POSITION_SALT = b"stegochat-pixel-positions-v2"
KDF_ITERATIONS = 200_000
MAX_FILL = 0.5                     # use at most half of the channels, to stay sparse


class StegoError(Exception):
    pass


def _fernet(passphrase: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=KDF_ITERATIONS)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(passphrase.encode())))


def _positions(passphrase: str, n_channels: int):
    """Yield distinct channel indices in a pseudo-random order determined by the key.

    The order only depends on the key, so the receiver regenerates exactly the same
    sequence; each new index is drawn independently, so reading a prefix (the header)
    gives the same positions the sender used.
    """
    seed = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), POSITION_SALT, KDF_ITERATIONS)
    rng = random.Random(seed)
    seen = set()
    while True:
        i = rng.randrange(n_channels)
        if i not in seen:
            seen.add(i)
            yield i


def _bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def capacity_bytes(img: Image.Image) -> int:
    """Total bytes that can be hidden (header included)."""
    return int(img.width * img.height * 3 * MAX_FILL) // 8


def max_message_bytes(img: Image.Image) -> int:
    """Approximate longest message (UTF-8 bytes) that fits in this image."""
    return max(0, capacity_bytes(img) - HEADER_LEN - FERNET_OVERHEAD - 16)


def _require_key(passphrase: str):
    if not passphrase:
        raise StegoError("A secret key is required: every StegoChat message is encrypted.")


def encode(cover_bytes: bytes, message: str, passphrase: str) -> bytes:
    """Encrypt `message` with `passphrase` and hide it in the cover image; returns PNG bytes."""
    _require_key(passphrase)
    try:
        img = Image.open(BytesIO(cover_bytes)).convert("RGB")
    except Exception:
        raise StegoError("Cover file is not a valid image.")
    salt = os.urandom(SALT_LEN)
    token = _fernet(passphrase, salt).encrypt(message.encode("utf-8"))
    body = base64.urlsafe_b64decode(token)          # raw bytes: uniform, no base64 bias
    payload = salt + struct.pack(">I", len(body)) + body
    if len(payload) > capacity_bytes(img):
        raise StegoError(f"Message too large for this image (max ~{max_message_bytes(img)} bytes). "
                         "Use a bigger image or a shorter message.")
    flat = bytearray(img.tobytes())
    for pos, bit in zip(_positions(passphrase, len(flat)), _bits(payload)):
        flat[pos] = (flat[pos] & 0xFE) | bit
    out = Image.frombytes("RGB", img.size, bytes(flat))
    buf = BytesIO()
    out.save(buf, format="PNG")
    return buf.getvalue()


def _read(flat: bytes, positions, nbytes: int) -> bytes:
    out = bytearray()
    for _ in range(nbytes):
        val = 0
        for _ in range(8):
            val = (val << 1) | (flat[next(positions)] & 1)
        out.append(val)
    return bytes(out)


def decode(stego_bytes: bytes, passphrase: str) -> str:
    _require_key(passphrase)
    try:
        img = Image.open(BytesIO(stego_bytes)).convert("RGB")
    except Exception:
        raise StegoError("File is not a valid image.")
    flat = img.tobytes()
    cap = capacity_bytes(img)
    # One message for every failure, so a wrong key reveals nothing about whether
    # the image contains a hidden message at all.
    not_found = StegoError("Wrong secret key, or this image has no StegoChat message.")
    if cap < HEADER_LEN + FERNET_OVERHEAD:
        raise not_found
    positions = _positions(passphrase, len(flat))
    header = _read(flat, positions, HEADER_LEN)
    salt, (length,) = header[:SALT_LEN], struct.unpack(">I", header[SALT_LEN:])
    if length < FERNET_OVERHEAD or HEADER_LEN + length > cap:
        raise not_found
    body = _read(flat, positions, length)
    try:
        return _fernet(passphrase, salt).decrypt(base64.urlsafe_b64encode(body)).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError):
        raise not_found
