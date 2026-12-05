"""Bounded, credential-free Discord CDN fetches for the current account only."""

from __future__ import annotations

import re
import struct
import time
from io import BytesIO
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from PIL import Image, ImageDraw


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# Never use deployment HTTP proxies for this fixed public CDN destination.
urlopen = build_opener(ProxyHandler({}), NoRedirect()).open
MAX_BYTES = 256 * 1024
DISCORD_USER_AGENT = "Kometa-Logscan/1.0 (+https://github.com/Kometa-Team/Logscan)"


class AvatarError(ValueError):
    """Only fixed reason codes, never upstream exceptions or identity data."""


def generic_avatar():
    image = Image.new("RGB", (64, 64), "#34394b")
    draw = ImageDraw.Draw(image)
    draw.ellipse((23, 10, 41, 28), fill="#c5c9d8")
    draw.ellipse((12, 33, 52, 73), fill="#c5c9d8")
    output = BytesIO()
    image.save(output, "PNG")
    return output.getvalue()


GENERIC_AVATAR = generic_avatar()


def fetch_avatar(user):
    """Accept only a server-retrieved Discord identity, never a URL or path."""
    if not isinstance(user, dict) or not isinstance(user.get("id"), str) or not re.fullmatch(r"[0-9]{1,20}", user["id"]):
        raise AvatarError("invalid_identity")
    avatar = user.get("avatar")
    if avatar is None:
        return GENERIC_AVATAR
    if not isinstance(avatar, str) or not re.fullmatch(r"(?:a_)?[0-9a-f]{32}", avatar):
        raise AvatarError("invalid_avatar_hash")
    url = f"https://cdn.discordapp.com/avatars/{user['id']}/{avatar}.png?size=128"
    deadline = time.monotonic() + 5
    with urlopen(Request(url, headers={"Accept": "image/png", "User-Agent": DISCORD_USER_AGENT}), timeout=3) as response:
        if response.geturl() != url or response.status != 200 or response.headers.get_content_type() != "image/png":
            raise AvatarError("invalid_cdn_response")
        length = response.headers.get("Content-Length")
        if length is not None and (not length.isascii() or not length.isdecimal() or not 0 < int(length) <= MAX_BYTES):
            raise AvatarError("invalid_length")
        data = bytearray()
        while len(data) <= MAX_BYTES:
            if time.monotonic() > deadline:
                raise AvatarError("deadline_exceeded")
            block = response.read1(min(16384, MAX_BYTES + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) > MAX_BYTES or (length is not None and len(data) != int(length)):
            raise AvatarError("invalid_size")
    # Inspect dimensions before decoding; never accept SVG, animation or a large
    # compressed image. Re-encode pixels only, dropping all upstream metadata.
    if len(data) < 33 or data[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" or any(not 0 < size <= 512 for size in struct.unpack(">II", data[16:24])):
        raise AvatarError("invalid_png_header")
    try:
        with Image.open(BytesIO(data), formats=["PNG"]) as image:
            if not 0 < image.width <= 512 or not 0 < image.height <= 512 or getattr(image, "n_frames", 1) != 1:
                raise AvatarError("invalid_dimensions")
            image.load()
            pixels = image.convert("RGBA")
            pixels.thumbnail((128, 128))
            clean = Image.new("RGBA", pixels.size)
            clean.paste(pixels)
            output = BytesIO()
            clean.save(output, "PNG")
            return output.getvalue()
    except AvatarError:
        raise
    except (OSError, ValueError, Image.DecompressionBombError):
        raise AvatarError("image_decode_failed") from None
