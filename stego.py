"""LSB image steganography with optional passphrase encryption (AES via Fernet)."""
import base64, os, struct
from io import BytesIO
from PIL import Image
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"STG1"          # marks an image that carries a StegoChat payload
FLAG_PLAIN, FLAG_ENC = 0, 1


class StegoError(Exception):
    pass


def _fernet(passphrase: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(passphrase.encode())))


def _bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def capacity_bytes(img: Image.Image) -> int:
    return (img.width * img.height * 3) // 8


def encode(cover_bytes: bytes, message: str, passphrase: str = "") -> bytes:
    """Hide `message` in the cover image; returns PNG bytes (lossless, required for LSB)."""
    try:
        img = Image.open(BytesIO(cover_bytes)).convert("RGB")
    except Exception:
        raise StegoError("Cover file is not a valid image.")
    body = message.encode("utf-8")
    flag, salt = FLAG_PLAIN, b""
    if passphrase:
        salt = os.urandom(16)
        body = salt + _fernet(passphrase, salt).encrypt(body)
        flag = FLAG_ENC
    payload = MAGIC + struct.pack(">BI", flag, len(body)) + body
    if len(payload) > capacity_bytes(img):
        raise StegoError(f"Message too large for this image (max ~{capacity_bytes(img) - 9} bytes). Use a bigger image.")
    flat = list(img.tobytes())
    for idx, bit in enumerate(_bits(payload)):
        flat[idx] = (flat[idx] & 0xFE) | bit
    out = Image.frombytes("RGB", img.size, bytes(flat))
    buf = BytesIO()
    out.save(buf, format="PNG")
    return buf.getvalue()


def _read(flat: bytes, nbytes: int, offset_bytes: int = 0) -> bytes:
    out = bytearray()
    start = offset_bytes * 8
    for b in range(nbytes):
        val = 0
        for i in range(8):
            val = (val << 1) | (flat[start + b * 8 + i] & 1)
        out.append(val)
    return bytes(out)


def decode(stego_bytes: bytes, passphrase: str = "") -> str:
    try:
        img = Image.open(BytesIO(stego_bytes)).convert("RGB")
    except Exception:
        raise StegoError("File is not a valid image.")
    flat = img.tobytes()
    if len(flat) < 9 * 8 or _read(flat, 4) != MAGIC:
        raise StegoError("No hidden StegoChat message found in this image.")
    flag, length = struct.unpack(">BI", _read(flat, 5, 4))
    if length > capacity_bytes(img) - 9:
        raise StegoError("Image appears corrupted (bad length).")
    body = _read(flat, length, 9)
    if flag == FLAG_ENC:
        if not passphrase:
            raise StegoError("This message is encrypted. Enter the secret key.")
        try:
            return _fernet(passphrase, body[:16]).decrypt(body[16:]).decode("utf-8")
        except InvalidToken:
            raise StegoError("Wrong secret key.")
    return body.decode("utf-8")
