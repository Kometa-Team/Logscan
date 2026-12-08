"""Cross-style People detection, verification and unified queue regressions."""

import importlib
import json
from datetime import UTC, datetime
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit

import pytest

from logscan_web.people_images import PEOPLE_IMAGE_STYLES, assess_people_images, parse_people_inventory, parse_people_readme, person_name_key
from logscan_web.scanner import extract_missing_people, scan_log
from logscan_web.storage import AnonymousAnalyticsStore, PeopleStore, ScanStore

BRUCE_ERROR = (
    "[2026-10-21 05:16:37,153] [library.py:329] [ERROR] | Metadata: url_poster failed to update poster to [URL] "
    "https://raw.githubusercontent.com/Kometa-Team/People-Images-bw/master/B/Images/Bruce%20Langley.jpg |"
)
HEADER = "[kometa.py:1] [INFO] | Version: 2.5.3 |\n"


def poster_error(style="bw", name="Bruce Langley", extension="jpg"):
    source = next(item for item in PEOPLE_IMAGE_STYLES if item.key == style)
    return f"Metadata: url_poster failed to update poster to [URL] https://raw.githubusercontent.com/Kometa-Team/{source.repository}/{source.branch}/B/Images/{quote(name)}.{extension}"


class Response:
    def __init__(self, value, age=0, content_type=None):
        self.value = value
        self.headers = {"Age": str(age)}
        self.status = 200
        if content_type:
            self.headers["Content-Type"] = content_type

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return self.value.encode() if isinstance(self.value, str) else json.dumps(self.value).encode()


@pytest.fixture
def service(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_STORE", str(tmp_path))
    monkeypatch.setenv("TMDB_API_KEY", "test-key")
    monkeypatch.setenv("DISCORD_PEOPLE_WEBHOOK_URL", "https://example.test/webhook")
    with patch("threading.Thread"):
        module = importlib.import_module("logscan_web.app")
    (tmp_path / "popular_people_cache.json").write_text(
        json.dumps({"updated_at": datetime.now(UTC).isoformat(), "people": [{"id": 909, "name": "Bruce Langley", "profile_path": "/bruce.jpg"}]}), encoding="utf-8"
    )
    state = {
        "missing": {"primary", "bw"},
        "unavailable": set(),
        "truncated": set(),
        "stale": set(),
        "calls": [],
        "notifications": [],
        "matches": [{"id": 909, "name": "Bruce Langley"}],
    }
    state.update(
        index_available=set(),
        http_errors={},
        split_styles=set(),
        split_failure=None,
        profile_unavailable=False,
        profile_missing=False,
        head_calls=[],
        head_present=set(),
        head_errors={},
    )

    def urlopen(request, timeout=0):
        url = request.full_url
        if request.get_method() == "HEAD":
            state["head_calls"].append(url)
            assert "Authorization" not in request.headers
            style = next(item for item in PEOPLE_IMAGE_STYLES if item.repository == urlsplit(url).path.split("/")[2])
            failure = state["head_errors"].get(style.key)
            if failure == "html":
                return Response("", content_type="text/html")
            if failure:
                raise HTTPError(url, failure, "Image unavailable", {}, None)
            extension = ".png" if style.key == "transparent" else ".jpg"
            if style.key in state["head_present"] and url.endswith(f"/B/Images/Bruce%20Langley{extension}"):
                return Response("", content_type="image/png" if style.key == "transparent" else "image/jpeg")
            raise URLError("image offline")
        state["calls"].append(url)
        if url == "https://example.test/webhook":
            state["notifications"].append(json.loads(request.data))
            return Response({})
        if "api.github.com/repos/Kometa-Team/" in url:
            style = next(item for item in PEOPLE_IMAGE_STYLES if item.repository == urlsplit(url).path.split("/")[3])
            if style.key in state["split_styles"]:
                revision = state.get("split_revision", "a" * 40)
                if url.endswith(f"/{style.branch}?recursive=1"):
                    raise HTTPError(url, 500, "Recursive tree too large", {}, None)
                if url.endswith(f"/{style.branch}"):
                    directories = [{"type": "tree", "path": "B", "sha": revision}]
                    if state["split_failure"] == "other_directory":
                        directories.append({"type": "tree", "path": "C", "sha": "b" * 40})
                    return Response({"sha": "root-revision", "truncated": False, "tree": directories})
                if url.endswith(f"/{'b' * 40}?recursive=1"):
                    raise HTTPError(url, 500, "Directory unavailable", {}, None)
                assert url.endswith(f"/{revision}?recursive=1")
                if state["split_failure"] == "unavailable":
                    raise URLError("directory offline")
                return Response(
                    {
                        "sha": "other-revision" if state["split_failure"] == "revision" else revision,
                        "truncated": state["split_failure"] == "truncated",
                        "tree": (
                            [{"path": 5}]
                            if state["split_failure"] == "malformed"
                            else [] if style.key in state["missing"] else [{"type": "blob", "path": "Images/Bruce Langley.png"}]
                        ),
                    },
                    age=3601 if state["split_failure"] == "stale" else 0,
                )
            if style.key in state["http_errors"]:
                raise HTTPError(url, state["http_errors"][style.key], "GitHub error", {"X-RateLimit-Remaining": "57"}, None)
            if style.key in state["unavailable"]:
                raise URLError("offline")
            paths = (
                [] if style.key in state["missing"] else [{"type": "blob", "path": "B/Images/Bruce Langley.png" if style.key == "transparent" else "B/Images/Bruce Langley.jpg"}]
            )
            return Response({"sha": "verified", "truncated": style.key in state["truncated"], "tree": paths}, age=3601 if style.key in state["stale"] else 0)
        if "raw.githubusercontent.com/Kometa-Team/" in url:
            style = next(item for item in PEOPLE_IMAGE_STYLES if item.repository == urlsplit(url).path.split("/")[2])
            if style.key not in state["index_available"]:
                raise URLError("index offline")
            count = 0 if style.key in state["missing"] else 1
            extension = "png" if style.key == "transparent" else "jpg"
            entry = f"* [Bruce Langley](https://raw.githubusercontent.com/Kometa-Team/{style.repository}/{style.branch}/B/Images/Bruce%20Langley.{extension})\n" if count else ""
            return Response(f"# Kometa People Images ({count} Images)\n" + entry)
        if "/search/person?" in url:
            if state.get("search_error"):
                raise HTTPError(url, state["search_error"], "private API failure", {}, None)
            if "search_data" in state:
                return Response(state["search_data"])
            return Response({"results": state["matches"]})
        if "/person/909/images?" in url:
            return Response({"profiles": [{"file_path": "/bruce.jpg"}]})
        if "/person/909?" in url:
            if state["profile_unavailable"]:
                raise URLError("TMDb offline")
            return Response({"id": 909, "name": "Bruce Langley", "profile_path": None if state["profile_missing"] else "/bruce.jpg"})
        raise AssertionError(f"Unexpected network request: {url}")

    monkeypatch.setattr(module, "urlopen", urlopen)

    def create():
        with patch("logscan_web.app.threading.Thread"):
            app = module.create_app()
        app.config["TESTING"] = True
        return app

    return state, create, tmp_path


def upload(app, content=BRUCE_ERROR):
    response = app.test_client().post("/api/scan", data={"log": (BytesIO((HEADER + content).encode()), "people.log")})
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.get_json()


def test_exact_bruce_error_and_streaming_parity():
    content = (HEADER + (BRUCE_ERROR + "\n") * 2000 + poster_error("signature")).encode()
    normal = scan_log("people.log", content)
    with patch("logscan_web.scanner.STREAM_SCAN_THRESHOLD", 1):
        streamed = scan_log("people.log", content)
    assert streamed.missing_people == normal.missing_people
    assert len(normal.missing_people) == 1
    person = normal.missing_people[0]
    assert person["name"] == "Bruce Langley" and person["tmdb_image_found"] is False
    assert person["source_styles"] == ["bw", "signature"]
    assert person["evidence_lines"] == list(range(2, 2003))
    assert person["occurrence_count"] == 2001


@pytest.mark.parametrize("name,extension", [("Hikaru Kondô", "jpg"), ("Lupita Nyong'o", "JPG"), ("Jean-Claude Van Damme", "png"), ("张子枫", "jpg")])
def test_encoded_unicode_names_and_mixed_case(name, extension):
    error = poster_error(name=name, extension=extension).replace("Metadata: url_poster failed to update poster", "METADATA: URL_POSTER FAILED TO UPDATE POSTER")
    result = extract_missing_people(error)
    assert result[0]["name"] == name
    assert result[0]["source_styles"] == ["bw"]


@pytest.mark.parametrize(
    "url",
    [
        "https://example.test/Bruce.jpg",
        "https://raw.githubusercontent.com.evil.test/Kometa-Team/People-Images-bw/master/B/Images/Bruce.jpg",
        "https://raw.githubusercontent.com@evil.test/Kometa-Team/People-Images-bw/master/B/Images/Bruce.jpg",
        "https://raw.githubusercontent.com/Other-Team/People-Images-bw/master/B/Images/Bruce.jpg",
        "https://raw.githubusercontent.com/Kometa-Team/People-Images-evil/master/B/Images/Bruce.jpg",
        "https://raw.githubusercontent.com/Kometa-Team/People-Images-bw/develop/B/Images/Bruce.jpg",
        "https://raw.githubusercontent.com/Kometa-Team/People-Images-bw/master/B/Images/Bruce.svg",
        "https://raw.githubusercontent.com/Kometa-Team/People-Images-bw/master/B/Images/%2e%2e%2fBruce.jpg",
        "https://raw.githubusercontent.com/Kometa-Team/People-Images-bw/master/B/Images/Bruce.jpg?redirect=evil",
        "https://raw.githubusercontent.com/Kometa-Team/Movie-Images/master/B/Images/Bruce.jpg",
    ],
)
def test_unrelated_and_malicious_failures_are_ignored(url):
    assert extract_missing_people("Metadata: url_poster failed to update poster to [URL] " + url) == []


def test_legacy_signals_preserve_tmdb_image_found():
    content = (
        "Detail: tmdb_person updated poster to [URL] https://image.tmdb.org/image.jpg\nline\nline\nFinished Bruce Langley Collection\n"
        "Collection Warning: No Poster Found at https://raw.githubusercontent.com/Kometa-Team/People-Images/master/Bruce%20Langley.jpg\n" + BRUCE_ERROR
    )
    result = extract_missing_people(content)
    assert len(result) == 1 and result[0]["tmdb_image_found"] is True
    assert result[0]["source_styles"] == ["bw", "primary"]
    assert set(result[0]["detection_reasons"]) == {"tmdb_person_updated_poster", "no_poster_found", "url_poster_update_failed"}


BRUCE_PROFILE = "/f4EOWUmznLqboq8Ce7jnlkHVK3Y.jpg"


def profile_failure(name="Bruce Langley", profile=BRUCE_PROFILE):
    return (
        f"Updating Metadata of {name} Collection\nMethod: tmdb_person Poster: https://image.tmdb.org/t/p/original{profile}\n"
        + "traceback detail\n" * 40
        + poster_error(name=name)
        + f"\nFinished {name} Collection\n"
    )


def test_actual_log_line_positions_images_and_streaming_parity():
    yetide = BRUCE_ERROR.replace("B/Images/Bruce%20Langley", "Y/Images/Yetide%20Badaki")
    messages = {
        1: HEADER.strip(),
        75026: "Updating Metadata of Yetide Badaki Collection",
        75030: "Method: tmdb_person Poster: https://image.tmdb.org/t/p/original/gNqftV18TpX1lz8YIVmwYLd0dt0.jpg",
        75071: yetide,
        75074: "Finished Yetide Badaki Collection",
        75145: "Updating Metadata of Bruce Langley Collection",
        75149: f"Method: tmdb_person Poster: https://image.tmdb.org/t/p/original{BRUCE_PROFILE}",
        75190: BRUCE_ERROR,
        75193: "Finished Bruce Langley Collection",
        83816: yetide,
        83817: BRUCE_ERROR,
    }
    content = "\n".join(messages.get(number, "work") for number in range(1, 83827)).encode()
    normal = scan_log("people.log", content)
    with patch("logscan_web.scanner.STREAM_SCAN_THRESHOLD", 1):
        streamed = scan_log("people.log", content)
    assert normal.missing_people == streamed.missing_people
    yetide, bruce = normal.missing_people
    assert yetide["name"] == "Yetide Badaki" and yetide["evidence_lines"] == [75071, 83816]
    assert bruce["name"] == "Bruce Langley" and bruce["evidence_lines"] == [75190, 83817]
    assert bruce["log_tmdb_image_path"] == BRUCE_PROFILE and bruce["log_tmdb_image_line"] == 75149
    assert yetide["log_tmdb_image_path"] == "/gNqftV18TpX1lz8YIVmwYLd0dt0.jpg"
    assert bruce["tmdb_image_found"] is True and yetide["tmdb_image_found"] is True


def test_collection_image_cannot_leak_to_another_person_or_from_an_untrusted_host():
    content = profile_failure(name="Other Person") + BRUCE_ERROR
    assert next(person for person in extract_missing_people(content) if person["name"] == "Bruce Langley").get("log_tmdb_image_path") is None
    content = profile_failure().replace("https://image.tmdb.org/", "https://example.test/")
    person = extract_missing_people(content)[0]
    assert person["tmdb_image_found"] is False and "log_tmdb_image_path" not in person


def test_repeated_people_evidence_is_capped_without_losing_occurrence_count():
    content = (HEADER + (BRUCE_ERROR + "\n") * 10005).encode()
    with patch("logscan_web.scanner.STREAM_SCAN_THRESHOLD", 1):
        person = scan_log("large.log", content).missing_people[0]
    assert person["occurrence_count"] == 10005
    assert person["evidence_lines"] == list(range(2, 10002))


@pytest.mark.parametrize("malformation", ["truncated", "host", "repository"])
def test_fallback_inventory_rejects_incomplete_or_untrusted_indexes(malformation):
    style = PEOPLE_IMAGE_STYLES[0]
    readme = "# Kometa People Images (1 Images)\n* [Hikaru Kondô](https://raw.githubusercontent.com/Kometa-Team/People-Images-1500/main/H/Images/Hikaru%20Kond%C3%B4.jpg)\n"
    assert "hikaru kondo" in parse_people_readme(style, readme)
    if malformation == "truncated":
        readme = readme.replace("(1 Images)", "(2 Images)")
    elif malformation == "host":
        readme = readme.replace("raw.githubusercontent.com", "example.test")
    else:
        readme = readme.replace("People-Images-1500/main", "People-Images-bw/master")
    assert parse_people_readme(style, readme) is None


@pytest.mark.parametrize("status", [403, 429, 500])
def test_validated_index_resolves_missing_names_without_github_api(service, status):
    state, create, root = service
    state["http_errors"] = {style.key: status for style in PEOPLE_IMAGE_STYLES}
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    app = create()
    result = upload(app)
    assert any(finding["id"] == "missing_people_images_pending" for finding in result["recommendations"])
    record = PeopleStore(root).list()[0]
    assert record["people_image_status"] == "incomplete"
    assert record["style_availability"]["bw"]["status"] == "missing"
    assert record["style_availability"]["bw"]["verification_source"] == "readme_index"
    assert "Not listed" in record["style_availability"]["bw"]["reason"]
    upload(app, poster_error("signature"))
    assert not any("api.github.com" in url for url in state["calls"])
    assert sum("raw.githubusercontent.com" in url for url in state["calls"]) == 7
    assert not state["head_calls"]


def test_seven_readmes_resolve_all_styles_and_survive_restart(service):
    state, create, root = service
    state["missing"] = set()
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    state["http_errors"] = {style.key: 500 for style in PEOPLE_IMAGE_STYLES}
    app = create()
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["people_image_status"] == "complete"
    assert all(style["image_url"].startswith("https://raw.githubusercontent.com/") for style in person["style_availability"].values())
    upload(app)
    restarted = create()
    assert restarted.test_client().get("/api/people").json["people"][0]["people_image_status"] == "complete"
    assert sum("README.md" in url for url in state["calls"]) == 7
    assert not any("api.github.com" in url for url in state["calls"])
    assert not state["head_calls"]
    assert len(list((root / ".people-readme-cache").glob("*.json"))) == 7


def test_saved_gabee_is_not_listed_in_seven_indexes_without_extra_requests(service, monkeypatch):
    state, create, root = service
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    state["missing"] = set()
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-3240392", "tmdb_id": 3240392, "name": "Gabee", "requested_by": [{"name": "Automation"}]})
    module = importlib.import_module("logscan_web.app")
    original_fetch = module.urlopen

    def fetch(request, **kwargs):
        if "/person/3240392?" in request.full_url:
            return Response({"id": 3240392, "name": "Gabee", "profile_path": "/gabee.jpg"})
        return original_fetch(request, **kwargs)

    monkeypatch.setattr(module, "urlopen", fetch)
    for _ in range(2):
        app = create()
        client = app.test_client()
        client.get("/api/people?background=1")
        app.extensions["people_loader"].future.result(timeout=5)
        payload = client.get("/api/people?background=1").json
        person = next(item for item in payload["people"] if item["tmdb_id"] == 3240392)
        assert not payload["loading"]["refreshing"]
        assert person["people_image_status"] == "incomplete"
        assert person["metadata_tags"] == ["TMDb Ready"]
        assert all(style["status"] == "missing" and style["verification_source"] == "readme_index" for style in person["style_availability"].values())
    assert sum("README.md" in url for url in state["calls"]) == 7
    assert not any("api.github.com" in url for url in state["calls"])
    assert not state["head_calls"]
    assert store.list()[0]["requested_by"] == [{"name": "Automation"}]


def test_seven_readme_downloads_start_concurrently(service, monkeypatch):
    from threading import Barrier

    state, create, _root = service
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    module = importlib.import_module("logscan_web.app")
    original_fetch = module.urlopen
    started = Barrier(7, timeout=5)

    def fetch(request, **kwargs):
        if request.full_url.endswith("/README.md"):
            started.wait()
        return original_fetch(request, **kwargs)

    monkeypatch.setattr(module, "urlopen", fetch)
    assert create().test_client().get("/api/people").status_code == 200
    assert sum("README.md" in url for url in state["calls"]) == 7
    assert not any("api.github.com" in url for url in state["calls"])
    assert not state["head_calls"]


def test_trending_gaps_do_not_trigger_file_trees_or_per_person_probes(service):
    state, create, root = service
    state["missing"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    (root / "popular_people_cache.json").write_text(
        json.dumps(
            {
                "updated_at": datetime.now(UTC).isoformat(),
                "people": [{"id": index + 1, "name": f"Trending Person {index}", "profile_path": "/current.jpg"} for index in range(250)],
            }
        ),
        encoding="utf-8",
    )
    client = create().test_client()
    payload = client.get("/api/people").json
    assert payload["people"]
    assert all(person["people_image_status"] == "incomplete" for person in payload["people"])
    client.get("/api/people?page=2")
    assert sum("README.md" in url for url in state["calls"]) == 7
    assert not any("api.github.com" in url for url in state["calls"])
    assert not state["head_calls"]
    assert not PeopleStore(root).list()


def test_new_log_candidate_uses_cached_readme_for_missing_style(service):
    state, create, root = service
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    app = create()
    assert app.test_client().get("/api/people").json["people"][0]["people_image_status"] == "incomplete"
    assert not any("api.github.com" in url for url in state["calls"])
    result = upload(app)
    assert any(item["id"] == "missing_people_images_pending" for item in result["recommendations"])
    assert PeopleStore(root).list()[0]["style_availability"]["bw"]["status"] == "missing"
    assert not any("api.github.com" in url for url in state["calls"])
    assert sum("README.md" in url for url in state["calls"]) == 7
    assert not state["head_calls"]


def test_valid_readme_prevents_directory_fallback_for_missing_transparent_image(service):
    state, create, root = service
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES}
    state["missing"] = {"transparent"}
    state["split_styles"] = {"transparent"}
    upload(create())
    assert PeopleStore(root).list()[0]["people_image_status"] == "incomplete"
    assert not any("api.github.com" in url for url in state["calls"])
    assert not state["head_calls"]


@pytest.mark.parametrize("missing", [False, True])
def test_large_transparent_inventory_uses_immutable_directory_trees(service, missing):
    state, create, root = service
    state["missing"] = {"transparent"} if missing else set()
    state["split_styles"] = {"transparent"}
    app = create()
    result = upload(app)
    finding_id = "missing_people_images_pending" if missing else "missing_people_images_available"
    assert any(finding["id"] == finding_id for finding in result["recommendations"])
    assert len(PeopleStore(root).list()) == int(missing)
    person = app.test_client().get("/api/people").json["people"][0]
    transparent = person["style_availability"]["transparent"]
    assert transparent["status"] == ("missing" if missing else "present")
    if not missing:
        assert transparent["image_url"].endswith("/B/Images/Bruce%20Langley.png")
    assert transparent["revision"] == "root-revision"
    assert person["people_image_status"] == ("incomplete" if missing else "complete")
    assert person["sources"] == (["missing", "trending"] if missing else ["trending"])
    assert sum("api.github.com" in url for url in state["calls"]) == 9
    assert sum("README.md" in url for url in state["calls"]) == 7


@pytest.mark.parametrize("status", [403, 429, 500])
def test_raw_png_clears_pending_queue_when_api_and_readme_are_unavailable(service, status):
    state, create, root = service
    state["http_errors"] = {style.key: status for style in PEOPLE_IMAGE_STYLES}
    state["index_available"] = {style.key for style in PEOPLE_IMAGE_STYLES if style.key != "transparent"}
    state["missing"] = {"transparent"}
    state["head_present"] = {"transparent"}
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-909", "tmdb_id": 909, "name": "Bruce Langley", "requested_by": [{"name": "Uploader"}]})
    app = create()
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["people_image_status"] == "complete" and person["sources"] == ["trending"]
    transparent = person["style_availability"]["transparent"]
    assert transparent["status"] == "present" and transparent["verification_source"] == "image_url"
    assert transparent["image_url"].endswith("/B/Images/Bruce%20Langley.png")
    assert store.list()[0]["people_image_status"] == "complete"
    assert store.list()[0]["requested_by"] == [{"name": "Uploader"}]
    assert app.test_client().get("/api/people?tags=Kometa+verification+pending").json["people"] == []
    result = upload(app)
    assert any(finding["id"] == "missing_people_images_available" for finding in result["recommendations"])
    assert len(state["head_calls"]) == 1
    assert not state["notifications"]


@pytest.mark.parametrize("failure", [404, 429, 500, "html", None])
def test_unsuccessful_raw_image_checks_keep_person_pending_and_cache_retry(service, failure):
    state, create, root = service
    state["http_errors"] = {"transparent": 403}
    state["missing"] = {"transparent"}
    if failure is not None:
        state["head_errors"] = {"transparent": failure}
    app = create()
    upload(app)
    record = PeopleStore(root).list()[0]
    assert record["people_image_status"] == "pending_verification"
    assert record["style_availability"]["transparent"]["status"] == "unknown"
    assert "HTTP 403" in record["style_availability"]["transparent"]["reason"]
    initial_calls = len(state["head_calls"])
    app.test_client().get("/api/people")
    assert len(state["head_calls"]) == initial_calls
    assert initial_calls == (2 if failure == 404 else 1)
    assert not state["notifications"]


@pytest.mark.parametrize("failure", ["unavailable", "revision", "truncated", "malformed", "stale"])
def test_incomplete_directory_trees_cannot_confirm_absence_without_index(service, failure):
    state, create, root = service
    state["missing"] = {"transparent"}
    state["split_styles"] = {"transparent"}
    state["split_failure"] = failure
    app = create()
    upload(app)
    record = PeopleStore(root).list()[0]
    assert record["people_image_status"] == "pending_verification"
    assert record["style_availability"]["transparent"]["status"] == "unknown"
    assert not state["notifications"]


@pytest.mark.parametrize("missing", [False, True])
def test_verified_directory_images_survive_failure_in_another_directory(service, monkeypatch, missing):
    import time

    state, create, root = service
    state["missing"] = {"transparent"} if missing else set()
    state["split_styles"] = {"transparent"}
    state["split_failure"] = "other_directory"
    app = create()
    upload(app)
    person = app.test_client().get("/api/people").json["people"][0]
    transparent = person["style_availability"]["transparent"]
    assert transparent["status"] == ("unknown" if missing else "present")
    if missing:
        assert PeopleStore(root).list()[0]["people_image_status"] == "pending_verification"
    else:
        assert transparent["image_url"].endswith("/B/Images/Bruce%20Langley.png")
        assert PeopleStore(root).list() == []
    assert sum("README.md" in url for url in state["calls"]) == 7
    initial_calls = len(state["calls"])
    now = time.monotonic()
    monkeypatch.setattr("logscan_web.app.time.monotonic", lambda: now + 301)
    app.test_client().get("/api/people")
    github_requests = [url for url in state["calls"][initial_calls:] if "api.github.com" in url]
    assert len(github_requests) == 3
    assert not any(f"/{'a' * 40}?recursive=1" in url for url in github_requests)
    initial_calls = len(state["calls"])
    state["split_revision"] = "c" * 40
    monkeypatch.setattr("logscan_web.app.time.monotonic", lambda: now + 602)
    app.test_client().get("/api/people")
    github_requests = [url for url in state["calls"][initial_calls:] if "api.github.com" in url]
    assert len(github_requests) == 4
    assert any(f"/{'c' * 40}?recursive=1" in url for url in github_requests)


@pytest.mark.parametrize("name", ["Tatsuo Sato", "Teetut Chungmanirat", "Tomohiro Ono"])
def test_index_absence_is_distinct_from_current_file_inventory(name):
    style = PEOPLE_IMAGE_STYLES[-1]
    index = parse_people_readme(style, "# Kometa People Images (0 Images)\n")
    result = assess_people_images({"name": name}, {style.label: index})
    assert result["style_availability"]["transparent"]["status"] == "missing"
    assert result["style_availability"]["transparent"]["verification_source"] == "readme_index"
    assert "Not listed" in result["style_availability"]["transparent"]["reason"]
    current = parse_people_inventory(style, {"sha": "current", "truncated": False, "tree": [{"type": "blob", "path": f"T/Images/{name}.png"}]})
    result = assess_people_images({"name": name}, {style.label: current})
    assert result["style_availability"]["transparent"]["status"] == "present"
    assert result["style_availability"]["transparent"]["image_url"].endswith(f"/T/Images/{quote(name)}.png")


@pytest.mark.parametrize("index_available", [False, True])
def test_failed_checks_explain_cause_and_retry_only_failed_styles(service, monkeypatch, index_available):
    import time

    state, create, _root = service
    state["http_errors"] = {"primary": 500}
    state["missing"] = {"primary"} if index_available else set()
    state["index_available"] = {"primary"} if index_available else set()
    app = create()
    result = upload(app)
    if index_available:
        assert PeopleStore(_root).list()[0]["style_availability"]["primary"]["status"] == "missing"
        assert any(item["id"] == "missing_people_images_pending" for item in result["recommendations"])
    else:
        finding = next(item for item in result["recommendations"] if item["id"] == "missing_people_images_unverified")
        assert "HTTP 500" in finding["description"] and "index could not be reached" in finding["description"]
    initial_calls = len(state["calls"])
    state["http_errors"] = {}
    now = time.monotonic()
    monkeypatch.setattr("logscan_web.app.time.monotonic", lambda: now + 301)
    app.test_client().get("/api/people")
    github_requests = [url for url in state["calls"][initial_calls:] if "api.github.com" in url]
    assert len(github_requests) == (0 if index_available else 1)
    assert all("People-Images-1500/" in url for url in github_requests)


def test_unresolved_person_still_shows_trusted_image_from_log(service):
    state, create, root = service
    state["matches"] = [{"id": 909, "name": "Bruce Langley"}, {"id": 910, "name": "Bruce Langley"}]
    app = create()
    result = upload(app, profile_failure())
    person = next(item for item in app.test_client().get("/api/people").json["people"] if item["tmdb_id"] is None)
    assert person["tmdb_image_source"] == "log" and person["tmdb_image_status"] == "available"
    assert person["tmdb_image"]["preview_url"] == "https://image.tmdb.org/t/p/w342" + BRUCE_PROFILE
    assert person["metadata_tags"] == ["TMDb unresolved"]
    assert PeopleStore(root).list()[0]["log_tmdb_image_path"] == BRUCE_PROFILE
    finding = next(item for item in result["recommendations"] if item["id"] == "missing_people_images_pending")
    assert finding["evidence_lines"] == [44] and "Log line number(s): 44" in finding["message"]
    assert "TMDb image observed at log line number(s): 3" in finding["message"]


def test_log_photo_resolves_duplicate_tmdb_names_without_another_person_or_notification(service):
    state, create, root = service
    state["matches"] = [
        {"id": 909, "name": "Bruce Langley", "profile_path": BRUCE_PROFILE},
        {"id": 910, "name": "Bruce Langley", "profile_path": None},
        {"id": 911, "name": "Bruce Langley", "profile_path": None},
    ]
    app = create()
    upload(app)
    assert PeopleStore(root).list()[0]["tmdb_id"] is None
    upload(app, profile_failure())
    records = PeopleStore(root).list()
    assert len(records) == 1 and records[0]["tmdb_id"] == 909
    assert len(state["notifications"]) == 1
    assert app.test_client().get("/api/people/export").text == "909|Bruce Langley"


def test_tmdb_lookup_failure_keeps_saved_preview_and_does_not_claim_image_missing(service):
    state, create, root = service
    state["profile_unavailable"] = True
    cache = {"updated_at": datetime.now(UTC).isoformat(), "people": [{"id": 909, "name": "Bruce Langley", "profile_path": None}]}
    (root / "popular_people_cache.json").write_text(json.dumps(cache), encoding="utf-8")
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-909", "name": "Bruce Langley", "tmdb_id": 909, "tmdb_profile_path": BRUCE_PROFILE, "tmdb_image_found": True})
    app = create()
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["tmdb_image_source"] == "saved" and person["metadata_tags"] == ["TMDb Ready"]
    assert person["tmdb_image_url"].endswith(BRUCE_PROFILE)
    store.upsert({"key": "tmdb-909", "tmdb_profile_path": "", "tmdb_image_found": False})
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["tmdb_image_status"] == "unknown" and person["metadata_tags"] == ["TMDb verification pending"]
    assert app.test_client().get("/api/people/export").text == ""


@pytest.mark.parametrize("missing", [{"bw"}, {"primary"}, {"bw", "rainier"}, {style.key for style in PEOPLE_IMAGE_STYLES}, set()])
def test_cross_style_assessment(missing):
    inventories = {
        style.label: (
            {}
            if style.key in missing
            else {"bruce langley": f"https://raw.githubusercontent.com/Kometa-Team/{style.repository}/{style.branch}/B/Images/Bruce%20Langley{style.extensions[0]}"}
        )
        for style in PEOPLE_IMAGE_STYLES
    }
    result = assess_people_images({"name": "BRUCE LANGLEY"}, inventories)
    assert result["people_image_status"] == ("incomplete" if missing & {"primary", "transparent"} else "complete")
    assert {key for key, value in result["style_availability"].items() if value["status"] == "missing"} == missing


def test_unknown_and_not_applicable(monkeypatch):
    from dataclasses import replace

    primary = replace(PEOPLE_IMAGE_STYLES[0], excluded_names=frozenset({"bruce langley"}))
    monkeypatch.setattr("logscan_web.people_images.PEOPLE_IMAGE_STYLES", (primary, PEOPLE_IMAGE_STYLES[-1]))
    result = assess_people_images({"name": "Bruce Langley"}, {})
    assert result["style_availability"]["primary"]["status"] == "not_applicable"
    assert result["people_image_status"] == "pending_verification"


def test_inventory_paths_capitalization_and_incomplete_responses():
    style = PEOPLE_IMAGE_STYLES[0]
    tree = {"sha": "verified", "truncated": False, "tree": [{"type": "blob", "path": "B/Images/BRUCE LANGLEY.JPG"}, {"type": "blob", "path": "README.md"}]}
    inventory = parse_people_inventory(style, tree)
    assert "bruce langley" in inventory
    assert parse_people_inventory(style, {**tree, "truncated": True}) is None
    assert parse_people_inventory(style, {"tree": []}) is None
    assert parse_people_inventory(style, {**tree, "tree": [{"path": 5}]}) is None
    assert person_name_key("Hikaru Kondô") == person_name_key("HIKARU KONDO")
    transparent = PEOPLE_IMAGE_STYLES[-1]
    assert parse_people_inventory(transparent, {**tree, "tree": [{"type": "blob", "path": "B/Images/Bruce Langley.png"}]})["bruce langley"].endswith(".png")


def test_existing_person_multiple_uploads_styles_notifications_and_export(service):
    state, create, root = service
    app = create()
    first = upload(app)
    second = upload(app, poster_error("primary"))
    duplicate = upload(app)
    records = PeopleStore(root).list()
    assert len(records) == 1
    assert records[0]["source_styles"] == ["bw", "primary"]
    assert len(records[0]["log_provenance"]) == 2
    assert records[0]["style_availability"]["primary"]["status"] == "missing"
    assert records[0]["style_availability"]["bw"]["status"] == "missing"
    assert len(state["notifications"]) == 1
    assert sum("/search/person?" in url for url in state["calls"]) == 1
    assert sum("api.github.com" in url for url in state["calls"]) == len(PEOPLE_IMAGE_STYLES)
    assert first["id"] == duplicate["id"] != second["id"]
    client = app.test_client()
    people = client.get("/api/people").json["people"]
    assert len(people) == 1 and people[0]["sources"] == ["missing", "trending"]
    assert client.get("/api/people/export").text == "909|Bruce Langley"
    assert AnonymousAnalyticsStore(root).snapshot()["totals"]["people_submitted"] == 1


def test_all_present_is_diagnostic_without_false_queue_entry(service):
    state, create, root = service
    state["missing"] = set()
    result = upload(create())
    assert not PeopleStore(root).list()
    advice = next(item for item in result["recommendations"] if item["id"] == "missing_people_images_available")
    assert "Plex connectivity" in advice["solution"]
    assert "Delete the collection" not in advice["solution"]
    assert not state["notifications"]


@pytest.mark.parametrize("failure", ["unavailable", "truncated", "stale"])
def test_inconclusive_inventory_retains_pending_person(service, failure):
    state, create, root = service
    state["missing"] = set()
    state[failure] = {"primary"}
    app = create()
    result = upload(app)
    assert PeopleStore(root).list()[0]["people_image_status"] == "pending_verification"
    assert any(item["id"] == "missing_people_images_unverified" for item in result["recommendations"])
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["people_image_status"] == "pending_verification"
    assert "missing" in person["sources"]
    assert not state["notifications"]


def test_reconciliation_retains_gap_then_completes_only_missing_source(service):
    state, create, root = service
    upload(create())
    state["missing"] = {"transparent"}
    app = create()
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["sources"] == ["missing", "trending"]
    assert person["style_availability"]["transparent"]["status"] == "missing"
    state["missing"] = set()
    app = create()
    assert app.test_client().get("/api/people").json["people"][0]["sources"] == ["trending"]
    assert PeopleStore(root).list()[0]["people_image_status"] == "complete"
    assert len(state["notifications"]) == 1


def test_ambiguous_identity_remains_unresolved(service):
    state, create, root = service
    state["matches"] = [{"id": 909, "name": "Bruce Langley"}, {"id": 910, "name": "Bruce Langley"}]
    app = create()
    upload(app)
    record = PeopleStore(root).list()[0]
    assert record["tmdb_id"] is None and record["key"].startswith("name-")
    unresolved = next(person for person in app.test_client().get("/api/people").json["people"] if person["person_key"].startswith("name-"))
    assert unresolved["tmdb_id"] is None
    assert unresolved["metadata_tags"] == ["TMDb unresolved"]
    assert unresolved["tmdb_lookup"]["status"] == "ambiguous"


@pytest.mark.parametrize(
    "matches, status, tag",
    [
        ([{"id": 909, "name": "Bruce Langley", "profile_path": "/bruce.jpg"}], "matched", "TMDb Ready"),
        ([], "no_match", "Missing TMDb"),
        ([{"id": 909, "name": "Bruce Langley"}, {"id": 910, "name": "Bruce Langley"}], "ambiguous", "TMDb unresolved"),
        ([{"id": 910, "name": "Different Person"}], "ambiguous", "TMDb unresolved"),
    ],
)
def test_refresh_verifies_legacy_name_only_records_and_persists_outcome(service, matches, status, tag):
    state, create, root = service
    state["matches"] = matches
    store = PeopleStore(root)
    original = store.upsert(
        {
            "key": "name-legacy",
            "name": "Bruce Langley",
            "tmdb_id": None,
            "requested_by": [{"id": "42", "name": "Original requester"}],
            "log_provenance": [{"log_url": "/scan/original", "evidence_lines": [44]}],
            "source_styles": ["bw"],
            "log_url": "/scan/original",
            "provenance_tags": ["Log Upload"],
        }
    )
    app = create()
    client = app.test_client()
    response = client.get("/api/people").json
    person = next(item for item in response["people"] if item["log_url"] == "/scan/original")
    assert person["metadata_tags"] == [tag]
    assert person["tmdb_lookup"]["status"] == status
    assert person["tmdb_id"] == (909 if status == "matched" else None)
    assert any(item["tag"] == tag and item["count"] == 1 for item in response["available_tags"])
    assert not any(item["tag"] == "TMDb verification pending" for item in response["available_tags"])
    record = store.list()[0]
    assert len(store.list()) == 1 and record["tmdb_lookup"]["status"] == status
    for field in ("key", "created_at", "requested_by", "log_provenance", "source_styles", "log_url", "provenance_tags"):
        assert record[field] == original[field]
    assert record["style_availability"]["bw"]["status"] == "missing"
    # Outcomes survive a new application/worker without another name lookup.
    create().test_client().get("/api/people")
    assert sum("/search/person?" in url for url in state["calls"]) == 1


@pytest.mark.parametrize("failure", [401, 429, 503, "malformed"])
def test_name_lookup_failure_retries_after_five_minutes_and_survives_restart(service, monkeypatch, failure):
    state, create, root = service
    if failure == "malformed":
        state["search_data"] = {"results": "invalid"}
    else:
        state["search_error"] = failure
    store = PeopleStore(root)
    store.upsert({"key": "name-legacy", "name": "Bruce Langley", "tmdb_id": None})
    app = create()
    person = next(item for item in app.test_client().get("/api/people").json["people"] if item["tmdb_id"] is None)
    assert person["metadata_tags"] == ["TMDb verification pending"]
    lookup = store.list()[0]["tmdb_lookup"]
    assert lookup["status"] == "unavailable" and lookup["retry_at"] - lookup["checked_at"] == 300
    assert "private" not in lookup["reason"] and "test-key" not in lookup["reason"]
    create().test_client().get("/api/people")
    assert sum("/search/person?" in url for url in state["calls"]) == 1
    monkeypatch.setattr("logscan_web.app.time.time", lambda: lookup["retry_at"] + 1)
    # Repeated failures retain a documented retry rather than becoming no-match.
    app.test_client().get("/api/people")
    assert store.list()[0]["tmdb_lookup"]["status"] == "unavailable"
    assert store.list()[0]["tmdb_lookup"]["retry_at"] > lookup["retry_at"]
    state.pop("search_data", None)
    state.pop("search_error", None)
    monkeypatch.setattr("logscan_web.app.time.time", lambda: lookup["retry_at"] + 302)
    app.test_client().get("/api/people")
    assert store.list()[0]["tmdb_id"] == 909
    assert store.list()[0]["tmdb_lookup"]["status"] == "matched"


def test_ingestion_persists_no_match_and_refresh_does_not_guess_from_trending(service):
    state, create, root = service
    state["matches"] = []
    app = create()
    upload(app)
    record = PeopleStore(root).list()[0]
    assert record["tmdb_lookup"]["status"] == "no_match"
    person = next(item for item in app.test_client().get("/api/people").json["people"] if item["person_key"] == record["key"])
    assert person["tmdb_id"] is None and person["metadata_tags"] == ["Missing TMDb"]
    assert sum("/search/person?" in url for url in state["calls"]) == 1


def test_multiple_search_pages_do_not_establish_unique_identity(service):
    state, create, root = service
    state["search_data"] = {"results": [{"id": 909, "name": "Bruce Langley"}], "total_pages": 2}
    app = create()
    upload(app)
    record = PeopleStore(root).list()[0]
    assert record["tmdb_id"] is None and record["tmdb_lookup"]["status"] == "ambiguous"


def test_cached_people_preview_does_not_attempt_name_verification(service):
    state, create, root = service
    PeopleStore(root).upsert({"key": "name-legacy", "name": "Bruce Langley", "tmdb_id": None})
    app = create()
    with patch.object(app.extensions["people_loader"], "read", return_value=(None, {"phase": "queued", "refreshing": True})):
        response = app.test_client().get("/api/people?background=1").json
    person = next(item for item in response["people"] if item["person_key"] == "name-legacy")
    assert person["tmdb_id"] is None and person["metadata_tags"] == ["TMDb verification pending"]
    assert state["calls"] == []


def test_name_fallback_upgrades_without_duplicate_identity(tmp_path):
    store = PeopleStore(tmp_path)
    store.upsert({"key": "name-old", "name": "Hikaru Kondô", "source_styles": ["bw"], "log_provenance": [{"log_url": "/scan/one"}]})
    person, created = store.upsert_with_status({"key": "tmdb-123", "tmdb_id": 123, "name": "Hikaru Kondo", "source_styles": ["primary"]})
    assert not created and len(store.list()) == 1
    assert person["key"] == "tmdb-123" and person["source_styles"] == ["bw", "primary"]
    assert person["log_provenance"] == [{"log_url": "/scan/one"}]


def test_reanalysis_enriches_existing_scan_provenance_without_a_duplicate_entry(tmp_path):
    store = PeopleStore(tmp_path)
    store.upsert({"key": "tmdb-1", "name": "Person", "log_provenance": [{"log_url": "https://logscan.example/scan/one", "source_url": "https://example.test/message"}]})
    record = store.upsert({"key": "tmdb-1", "log_provenance": [{"log_url": "/scan/one", "source_url": None, "evidence_lines": [75190]}]})
    assert len(record["log_provenance"]) == 1
    assert record["log_provenance"][0]["evidence_lines"] == [75190]
    assert record["log_provenance"][0]["source_url"] == "https://example.test/message"


def test_inventory_reconciliation_batches_writes_and_preserves_last_log_timestamp(tmp_path):
    store = PeopleStore(tmp_path)
    for person_id in (1, 2):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": f"Person {person_id}", "requested_by": [{"name": "Uploader"}]})
    before = store.list()
    with patch.object(store, "_write", wraps=store._write) as write:
        after = store.reconcile_image_availability({})
        write.assert_called_once()
    with patch.object(store, "_write") as write:
        store.reconcile_image_availability({})
        write.assert_not_called()
    for original, updated in zip(before, after):
        assert updated["last_seen_at"] == original["last_seen_at"]
        assert updated["requested_by"] == original["requested_by"]
        assert updated["people_image_status"] == "pending_verification"


def test_ambiguous_name_does_not_select_one_existing_identity(tmp_path):
    store = PeopleStore(tmp_path)
    for person_id in (1, 2):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Shared Name"})
    record, created = store.upsert_with_status({"key": "name-shared", "name": "Shared Name", "identity_ambiguous": True})
    assert created and record["key"] == "name-shared" and len(store.list()) == 3


def test_legacy_manual_completion_does_not_hide_missing_work(service):
    _state, create, root = service
    app = create()
    upload(app)
    PeopleStore(root).upsert({"key": "tmdb-909", "manually_completed": True})
    person = app.test_client().get("/api/people").json["people"][0]
    assert "missing" in person["sources"]


def test_legacy_flag_and_exclusion_files_do_not_hide_or_flag_requests(service):
    _state, create, root = service
    app = create()
    upload(app)
    (root / "popular_people_exclusions.json").write_text("[909]", encoding="utf-8")
    (root / "popular_people_checked.json").write_text('{"909":"2099-01-01T00:00:00+00:00"}', encoding="utf-8")
    (root / "popular_people_flags.json").write_text('{"909":{"reason":"old flag"}}', encoding="utf-8")
    person = app.test_client().get("/api/people").json["people"][0]
    assert person["tmdb_id"] == 909
    assert "flag_reason" not in person


def test_distinct_style_path_conventions(monkeypatch):
    from dataclasses import replace

    style = replace(PEOPLE_IMAGE_STYLES[-1], image_paths=(r"portraits/[^/]+",))
    monkeypatch.setattr("logscan_web.people_images.PEOPLE_IMAGE_STYLES", (style,))
    inventory = parse_people_inventory(style, {"sha": "verified", "truncated": False, "tree": [{"type": "blob", "path": "portraits/Bruce Langley.png"}]})
    assert "bruce langley" in inventory


@pytest.mark.parametrize("action", ["check", "exclude", "flag"])
def test_retired_actions_do_not_remove_requests_during_later_backfill(service, action, monkeypatch):
    _state, create, root = service
    app = create()
    first = upload(app)
    client = app.test_client()
    client.get("/people")
    app.config.update(DISCORD_CLIENT_ID="client", DISCORD_CLIENT_SECRET="secret", DISCORD_GUILD_ID="12345", DISCORD_SUPPORT_ROLE_IDS={"54321"})
    monkeypatch.setattr("logscan_web.support._discord_request", lambda *args, **kwargs: {"user": {"id": "42"}, "roles": ["54321"]})
    with client.session_transaction() as session:
        session["support_authorized_at"] = 9999999999
        session["discord_oauth"] = app.extensions["discord_oauth"].create(
            {"id": "42", "username": "Support Person"},
            app.config,
            {"access_token": "access-token", "refresh_token": "refresh-token", "expires_at": datetime.now(UTC).timestamp() + 3600},
        )
        csrf = session["people_csrf"]
    assert client.post(f"/api/people/tmdb-909/{action}", headers={"X-CSRF-Token": csrf}).status_code == 404
    upload(app, poster_error("signature"))
    ScanStore(root).update_metadata(first["id"], analysis_version=8)
    app.extensions["backfill_scan_analysis"]()
    assert any(person["tmdb_id"] == 909 for person in client.get("/api/people").json["people"])


def test_historical_reanalysis_enqueues_new_candidates_without_receipts_or_statistics_changes(service):
    state, create, root = service
    from logscan_web.app import ANALYSIS_VERSION

    store = ScanStore(root)
    content = (HEADER + profile_failure()).encode()
    result = scan_log("old.log", content)
    result.metadata["analysis_version"] = 11
    state["matches"] = [{"id": 909, "name": "Bruce Langley", "profile_path": BRUCE_PROFILE}, {"id": 910, "name": "Bruce Langley", "profile_path": None}]
    result.overview.update(upload_source="discord", uploaded_by="Old Uploader", uploaded_by_id="42", message_url="https://example.test/message")
    scan_id, _token = store.create("old.log", content, result)
    before = store.get(scan_id)
    app = create()
    analytics_before = AnonymousAnalyticsStore(root).snapshot()
    app.extensions["backfill_scan_analysis"]()
    after = store.get(scan_id)
    for field in ("id", "created_at", "delete_token_hash"):
        assert after[field] == before[field]
    assert after["metadata"]["analysis_version"] == ANALYSIS_VERSION == 14
    assert after["overview"]["uploaded_by_id"] == "42"
    record = PeopleStore(root).list()[0]
    assert record["name"] == "Bruce Langley" and record["source_styles"] == ["bw"]
    assert record["tmdb_id"] == 909 and record["log_tmdb_image_path"] == BRUCE_PROFILE
    assert record["log_evidence_lines"] == [44] and record["log_tmdb_image_line"] == 3
    assert record["requested_by"] == [{"name": "Old Uploader", "id": "42"}]
    assert any(item["id"] == "missing_people_images_pending" for item in after["recommendations"])
    with patch("logscan_web.app.scan_archive_path") as scan:
        app.extensions["backfill_scan_analysis"]()
        scan.assert_not_called()
    assert AnonymousAnalyticsStore(root).snapshot() == analytics_before
    assert not state["notifications"]
