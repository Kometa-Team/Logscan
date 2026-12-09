"""Verify worker-proposed TMDb sources; never discover, rank or process images."""

import json
import time
from urllib.parse import urlencode
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from flask import current_app

from .discord_avatar import NoRedirect
from .people_images import tmdb_image_path

urlopen = build_opener(ProxyHandler({}), NoRedirect()).open


def verified_tmdb_profile_details(person_id):
    # Import locally to keep the protocol's storage module independent.
    from .people_jobs import JobError

    key = current_app.config.get("TMDB_API_KEY")
    if not key:
        raise JobError("TMDb source verification is unavailable.", 503)
    metadata_url = f"https://api.themoviedb.org/3/person/{person_id}/images?" + urlencode({"api_key": key})
    try:
        with urlopen(Request(metadata_url, headers={"Accept": "application/json"}), timeout=5) as response:
            if response.status != 200 or response.geturl() != metadata_url or response.headers.get_content_type() != "application/json":
                raise JobError("TMDb source identity could not be verified.", 503)
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise JobError("TMDb source metadata exceeds its bound.", 503)
            metadata = json.loads(raw)
        if not isinstance(metadata, dict) or type(metadata.get("id")) is not int or metadata["id"] != person_id or not isinstance(metadata.get("profiles"), list):
            raise JobError("TMDb person identity does not match this job.", 409)
        profiles, seen = [], set()
        for item in metadata["profiles"]:
            path = item.get("file_path") if isinstance(item, dict) else None
            if isinstance(path, str) and len(path) <= 128 and tmdb_image_path("https://image.tmdb.org/t/p/original" + path) == path and path not in seen:
                width, height = item.get("width"), item.get("height")
                if not (type(width) is int and type(height) is int and 0 < width <= 100000 and 0 < height <= 100000):
                    width, height = None, None
                profiles.append({"path": path, "width": width, "height": height})
                seen.add(path)
        return profiles
    except HTTPError as error:
        if error.code == 429:
            raise JobError("TMDb is rate limiting photo verification. Wait before trying again.", 429) from None
        raise JobError("TMDb source verification is temporarily unavailable.", 503) from None
    except (OSError, ValueError, TypeError):
        raise JobError("TMDb source verification is temporarily unavailable.", 503) from None


def verified_tmdb_profiles(person_id):
    return [profile["path"] for profile in verified_tmdb_profile_details(person_id)]


def require_claim_photo(person_id, verify_person):
    """Check current TMDb identity and at least one verified photograph."""
    from .people_jobs import JobError

    person, status = verify_person(person_id)
    if not person or person.get("id") != person_id:
        raise JobError("Cannot verify this person with TMDb. Try again later.", status if status >= 400 else 503)
    path = person.get("profile_path")
    if isinstance(path, str) and tmdb_image_path("https://image.tmdb.org/t/p/original" + path) == path:
        return
    if not verified_tmdb_profiles(person_id):
        raise JobError("No TMDb photograph is available. Add one on TMDb before claiming this request.", 409)


def verified_tmdb_source(person_id, path, expected_sha):
    from .people_jobs import MAX_IMAGE_BYTES, JobError, digest, validate_image

    if not isinstance(path, str) or tmdb_image_path("https://image.tmdb.org/t/p/original" + path) != path:
        raise JobError("Only an exact TMDb profile path is accepted.", 400)
    if path not in verified_tmdb_profiles(person_id):
        raise JobError("This profile is not verified for the job's TMDb person.", 409)
    image_url = "https://image.tmdb.org/t/p/original" + path
    try:
        deadline = time.monotonic() + 15
        with urlopen(Request(image_url, headers={"Accept": "image/jpeg"}), timeout=5) as response:
            if response.status != 200 or response.geturl() != image_url or response.headers.get_content_type() != "image/jpeg":
                raise JobError("TMDb returned an unsupported source response.", 422)
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isascii() or not length.isdecimal() or not 0 < int(length) <= MAX_IMAGE_BYTES):
                raise JobError("TMDb source exceeds its size bound.", 413)
            data = bytearray()
            while len(data) <= MAX_IMAGE_BYTES:
                if time.monotonic() > deadline:
                    raise JobError("TMDb source verification timed out.", 503)
                block = response.read1(min(65536, MAX_IMAGE_BYTES + 1 - len(data)))
                if not block:
                    break
                data.extend(block)
            if length is not None and len(data) != int(length):
                raise JobError("TMDb source length mismatch.", 422)
        if digest(data) != expected_sha or validate_image(data)["format"] != "JPEG":
            raise JobError("TMDb source bytes do not match the proposed hash.", 409)
        return bytes(data)
    except (OSError, ValueError, TypeError):
        # No upstream exception text: URLs can contain the server's API key.
        raise JobError("TMDb source verification is temporarily unavailable.", 503) from None
