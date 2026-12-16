"""The real S3 SigV4 presigner was never exercised: every existing drive test injected a fake
object store that returned made-up URLs. These tests sign with the shipped implementation and a fake
HTTP transport (no network), so the properties clients and S3 actually depend on are asserted:

* the URL carries ``X-Amz-Algorithm`` / ``Credential`` / ``Date`` / ``Expires`` / ``Signature``;
* an upload is *bound* to ``Content-Length`` (wrong size → S3 refuses);
* expiry follows configuration (900 s upload, 300 s download);
* an object can be uploaded and downloaded back byte-for-byte;
* another account cannot mint a download URL for someone else's file;
* the object key is built from server-side values, so user-supplied paths cannot escape the prefix.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

from aa_control.app import create_app
from aa_control.core.config import S3ObjectStoreConfig
from aa_control.core.drive import presign_s3_url
from aa_control.infra.object_store import S3ObjectStore
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

BUCKET = "aa-drive-test"
PUBLIC_ENDPOINT = "https://s3.example.test"
INTERNAL_ENDPOINT = "http://minio.internal:9000"
ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
REGION = "us-east-1"
KEY_PREFIX = "aa-drive"
FIXED_NOW = datetime(2026, 12, 16, 8, 0, 0, tzinfo=UTC)


def _config(*, key_prefix: str = KEY_PREFIX) -> S3ObjectStoreConfig:
    return S3ObjectStoreConfig(
        endpoint=INTERNAL_ENDPOINT,
        bucket=BUCKET,
        access_key_id=ACCESS_KEY,
        secret_access_key=SECRET_KEY,
        region=REGION,
        public_endpoint=PUBLIC_ENDPOINT,
        path_style=True,
        key_prefix=key_prefix,
    )


def _query(url: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(url).query, keep_blank_values=True)


def _signature(url: str) -> str:
    return _query(url)["X-Amz-Signature"][0]


def _object_key_of(url: str) -> str:
    """``https://s3.example.test/<bucket>/<key>?…`` -> ``<key>``."""
    path = urlsplit(url).path
    prefix = f"/{BUCKET}/"
    assert path.startswith(prefix), path
    return unquote(path[len(prefix) :])


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeS3Backend:
    """In-memory S3 behind `httpx.MockTransport`; enforces the signed `Content-Length` like S3 does."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.expected_upload_sizes: dict[str, int] = {}
        self.requests: list[tuple[str, str]] = []

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, str(request.url)))
        path = unquote(request.url.path)
        parts = path.lstrip("/").split("/", 1)
        if len(parts) != 2 or parts[0] != BUCKET:
            return httpx.Response(400, content=b"<Error><Code>InvalidRequest</Code></Error>")
        key = parts[1]
        if request.method == "PUT":
            body = await request.aread()
            expected = self.expected_upload_sizes.get(key)
            sent_length = request.headers.get("content-length")
            if expected is not None and sent_length != str(expected):
                # SigV4 signed headers cover `content-length`: a different length fails the signature.
                return httpx.Response(403, content=b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
            if sent_length is None or len(body) != int(sent_length):
                return httpx.Response(400, content=b"<Error><Code>IncompleteBody</Code></Error>")
            self.objects[key] = body
            return httpx.Response(200, headers={"etag": '"fake-etag"'})
        if request.method == "HEAD":
            body = self.objects.get(key)
            if body is None:
                return httpx.Response(404)
            return httpx.Response(
                200,
                headers={
                    "content-length": str(len(body)),
                    "etag": '"fake-etag"',
                    "content-type": "application/octet-stream",
                },
            )
        if request.method == "GET":
            body = self.objects.get(key)
            if body is None:
                return httpx.Response(404)
            return httpx.Response(200, content=body)
        return httpx.Response(405)


def _s3_store(backend: FakeS3Backend) -> S3ObjectStore:
    http_client = httpx.AsyncClient(transport=backend.transport)
    return S3ObjectStore(_config(), http_client=http_client)


def _presigned_upload_url(*, object_key: str, size_bytes: int, expires_seconds: int = 900) -> str:
    url, _headers = presign_s3_url(
        method="PUT",
        endpoint=PUBLIC_ENDPOINT,
        bucket=BUCKET,
        object_key=object_key,
        access_key_id=ACCESS_KEY,
        secret_access_key=SECRET_KEY,
        region=REGION,
        expires_seconds=expires_seconds,
        signed_headers={"Content-Length": str(size_bytes)},
        now=FIXED_NOW,
    )
    return url


@pytest.mark.asyncio
async def test_presigned_upload_url_structure_and_content_length_binding() -> None:
    store = S3ObjectStore(_config())
    target = await store.presign_upload(
        object_key="aa-drive/u/u_1/transfer/drv_abc",
        size_bytes=1234,
        content_type="application/pdf",
        expires_seconds=900,
    )

    parsed = urlsplit(target.url)
    query = _query(target.url)
    assert target.method == "PUT"
    # Presigning uses the public endpoint, never the internal one.
    assert parsed.netloc == "s3.example.test"
    assert parsed.path == f"/{BUCKET}/aa-drive/u/u_1/transfer/drv_abc"
    assert query["X-Amz-Algorithm"] == ["AWS4-HMAC-SHA256"]
    assert query["X-Amz-Expires"] == ["900"]
    assert query["X-Amz-Date"][0].endswith("Z")
    assert len(query["X-Amz-Credential"][0].split("/")) == 5
    assert query["X-Amz-Credential"][0].startswith(f"{ACCESS_KEY}/")
    assert query["X-Amz-Credential"][0].endswith(f"/{REGION}/s3/aws4_request")
    assert len(query["X-Amz-Signature"][0]) == 64
    # The signature covers the size: `content-length` and `host` are both signed headers.
    signed_headers = query["X-Amz-SignedHeaders"][0].split(";")
    assert "content-length" in signed_headers
    assert "content-type" in signed_headers
    assert "host" in signed_headers
    assert signed_headers == sorted(signed_headers)
    # The client must send exactly the headers that were signed.
    assert target.headers == {"Content-Length": "1234", "Content-Type": "application/pdf"}

    # Expiry semantics: now + 900s.
    expires_at = datetime.fromisoformat(target.expires_at.replace("Z", "+00:00"))
    delta = expires_at - datetime.now(UTC)
    assert timedelta(seconds=880) <= delta <= timedelta(seconds=900)


@pytest.mark.asyncio
async def test_upload_signature_is_bound_to_the_declared_size() -> None:
    """Two upload URLs for the same object differ only because the signed Content-Length differs."""
    key = "aa-drive/u/u_1/transfer/drv_abc"
    small = _signature(_presigned_upload_url(object_key=key, size_bytes=10))
    large = _signature(_presigned_upload_url(object_key=key, size_bytes=4096))
    assert small != large
    # Deterministic for identical inputs (no hidden time/ordering input).
    assert small == _signature(_presigned_upload_url(object_key=key, size_bytes=10))
    # A different secret produces a different signature for the same request.
    other_secret_url, _ = presign_s3_url(
        method="PUT",
        endpoint=PUBLIC_ENDPOINT,
        bucket=BUCKET,
        object_key=key,
        access_key_id=ACCESS_KEY,
        secret_access_key="another-secret-key",
        region=REGION,
        expires_seconds=900,
        signed_headers={"Content-Length": "10"},
        now=FIXED_NOW,
    )
    assert _signature(other_secret_url) != small


@pytest.mark.asyncio
async def test_presigned_download_url_structure_and_expiry() -> None:
    store = S3ObjectStore(_config())
    target = await store.presign_download(
        object_key="aa-drive/u/u_1/transfer/drv_abc",
        filename="报告 2026.pdf",
        content_type="application/pdf",
        expires_seconds=300,
    )

    query = _query(target.url)
    assert target.method == "GET"
    assert target.headers == {}  # a GET needs no extra signed headers
    assert query["X-Amz-Expires"] == ["300"]
    assert query["X-Amz-SignedHeaders"] == ["host"]
    assert len(query["X-Amz-Signature"][0]) == 64
    # Attachment name is carried as a signed S3 response override, with an ASCII fallback and UTF-8.
    disposition = query["response-content-disposition"][0]
    assert disposition.startswith("attachment; filename=")
    assert "filename*=UTF-8''" in disposition
    assert query["response-content-type"] == ["application/pdf"]

    expires_at = datetime.fromisoformat(target.expires_at.replace("Z", "+00:00"))
    delta = expires_at - datetime.now(UTC)
    assert timedelta(seconds=280) <= delta <= timedelta(seconds=300)

    # A download URL without a filename does not invent a disposition override.
    bare = await store.presign_download(
        object_key="aa-drive/u/u_1/transfer/drv_abc",
        filename=None,
        content_type=None,
        expires_seconds=300,
    )
    assert "response-content-disposition" not in _query(bare.url)
    assert "response-content-type" not in _query(bare.url)


def test_expiry_is_clamped_to_the_sigv4_window() -> None:
    """S3 only accepts 1 s … 604800 s; the signer clamps instead of emitting an unusable URL."""
    url_min, _ = presign_s3_url(
        method="GET",
        endpoint=PUBLIC_ENDPOINT,
        bucket=BUCKET,
        object_key="k",
        access_key_id=ACCESS_KEY,
        secret_access_key=SECRET_KEY,
        expires_seconds=0,
        now=FIXED_NOW,
    )
    url_max, _ = presign_s3_url(
        method="GET",
        endpoint=PUBLIC_ENDPOINT,
        bucket=BUCKET,
        object_key="k",
        access_key_id=ACCESS_KEY,
        secret_access_key=SECRET_KEY,
        expires_seconds=10**9,
        now=FIXED_NOW,
    )
    assert _query(url_min)["X-Amz-Expires"] == ["1"]
    assert _query(url_max)["X-Amz-Expires"] == ["604800"]


def test_object_key_is_built_from_server_side_values_only() -> None:
    store = S3ObjectStore(_config())
    assert store.build_object_key(user_id="u_1", purpose="transfer", file_id="drv_abc") == (
        "aa-drive/u/u_1/transfer/drv_abc"
    )
    # An empty prefix must not leave a leading slash in the key.
    unprefixed = S3ObjectStore(_config(key_prefix=""))
    assert unprefixed.build_object_key(user_id="u_1", purpose="assistant_vfs", file_id="drv_abc") == (
        "u/u_1/assistant_vfs/drv_abc"
    )
    # Prefix slashes are normalized away by the config object.
    slashed = S3ObjectStore(_config(key_prefix="/aa-drive/"))
    assert slashed.build_object_key(user_id="u_1", purpose="transfer", file_id="drv_abc") == (
        "aa-drive/u/u_1/transfer/drv_abc"
    )


def _make_drive_app(settings, db_engine, redis_client, router_pool, push_provider, store: S3ObjectStore):
    return create_app(
        settings=settings,
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
        object_store=store,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )


async def _register_user(client: httpx.AsyncClient, email: str) -> tuple[dict, dict[str, str]]:
    res = await client.post(
        "/auth/register",
        json={
            "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
            "email": email,
            "password": "password-1234",
            "display_name": email.split("@")[0],
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    return body["user"], {"Authorization": f"Bearer {body['access_token']}"}


async def _app_client(settings, db_engine, redis_client, router_pool, push_provider, backend: FakeS3Backend):
    store = _s3_store(backend)
    app = _make_drive_app(settings, db_engine, redis_client, router_pool, push_provider, store)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.v3.example.test")
    return client, store


@pytest.mark.asyncio
async def test_real_presigner_round_trip_and_cross_user_isolation(
    settings, db_engine, redis_client, router_pool, push_provider
) -> None:
    """Upload with the real signer, download with the real signer, then try to steal it."""
    backend = FakeS3Backend()
    client, store = await _app_client(settings, db_engine, redis_client, router_pool, push_provider, backend)
    payload = b"real sigv4 round trip payload" * 100

    async with client:
        owner, owner_hdr = await _register_user(client, "presign-owner@example.test")
        intruder, intruder_hdr = await _register_user(client, "presign-intruder@example.test")

        created = await client.post(
            "/drive/uploads",
            json={
                "purpose": "transfer",
                "size_bytes": len(payload),
                "sha256": _sha256_hex(payload),
                "filename": "report.pdf",
                "mime_type": "application/pdf",
                "folder": "/Docs",
            },
            headers=owner_hdr,
        )
        assert created.status_code == 201, created.text
        file_id = created.json()["file"]["id"]
        upload = created.json()["upload"]

        object_key = _object_key_of(upload["url"])
        # Key layout: <prefix>/u/<user id>/<purpose>/<server-generated file id>. The client never
        # supplies any part of it (no filename, no folder, no traversal sequence).
        assert object_key == f"{KEY_PREFIX}/u/{owner['id']}/transfer/{file_id}"
        assert file_id.startswith("drv_")
        assert ".." not in object_key and "report.pdf" not in object_key

        upload_query = _query(upload["url"])
        assert upload["method"] == "PUT"
        assert upload_query["X-Amz-Expires"] == [str(settings.drive.upload_url_ttl_seconds)]
        assert "content-length" in upload_query["X-Amz-SignedHeaders"][0].split(";")
        # The signed size is the declared size; sending a different one fails the signature.
        assert upload["headers"]["Content-Length"] == str(len(payload))
        backend.expected_upload_sizes[object_key] = len(payload)

        async with httpx.AsyncClient(transport=backend.transport) as s3_client:
            # A Content-Length different from the signed one breaks the signature: S3 refuses it.
            forged_length = await s3_client.put(
                upload["url"],
                headers={**upload["headers"], "Content-Length": str(len(payload) + 1)},
                content=payload,
            )
            assert forged_length.status_code == 403
            assert object_key not in backend.objects

            # A body shorter than the signed length is refused as an incomplete upload too.
            too_short = await s3_client.put(upload["url"], headers=upload["headers"], content=payload[:10])
            assert too_short.status_code == 400
            assert object_key not in backend.objects

            # The declared size succeeds and the bytes land in the bucket.
            stored = await s3_client.put(upload["url"], headers=upload["headers"], content=payload)
            assert stored.status_code == 200
            assert backend.objects[object_key] == payload

        completed = await client.post(
            f"/drive/files/{file_id}/complete",
            json={"etag": "fake-etag"},
            headers=owner_hdr,
        )
        assert completed.status_code == 200, completed.text
        assert completed.json()["status"] == "ready"

        # Download URL: real signature, download TTL, S3 response overrides.
        download = await client.get(f"/drive/files/{file_id}/download-url", headers=owner_hdr)
        assert download.status_code == 200, download.text
        target = download.json()["download"]
        download_query = _query(target["url"])
        assert target["method"] == "GET"
        assert download_query["X-Amz-Expires"] == [str(settings.drive.download_url_ttl_seconds)]
        assert download_query["response-content-disposition"][0].startswith("attachment;")
        assert "report.pdf" in download_query["response-content-disposition"][0]
        assert download_query["response-content-type"] == ["application/pdf"]

        async with httpx.AsyncClient(transport=backend.transport) as s3_client:
            fetched = await s3_client.get(target["url"])
        assert fetched.status_code == 200
        assert fetched.content == payload  # upload → download content consistency

        # Cross-user: another account is refused and gets no signed URL.
        requests_before = len(backend.requests)
        stolen_url = await client.get(f"/drive/files/{file_id}/download-url", headers=intruder_hdr)
        assert stolen_url.status_code in (403, 404), stolen_url.text
        assert stolen_url.json()["code"] == "permission_denied"
        assert "X-Amz-Signature" not in stolen_url.text
        assert "s3.example.test" not in stolen_url.text
        # The refusal happened before any signing/storage work.
        assert len(backend.requests) == requests_before

        # The file itself is not readable either, and listing never shows it.
        assert (await client.get(f"/drive/files/{file_id}", headers=intruder_hdr)).status_code == 403
        entries = await client.get("/drive/entries", params={"path": "/"}, headers=intruder_hdr)
        assert entries.status_code == 200
        assert [f["id"] for f in entries.json()["files"]] == []
        assert intruder["id"] != owner["id"]

        await store.close()


@pytest.mark.asyncio
async def test_user_supplied_paths_never_reach_the_signed_object_key(
    settings, db_engine, redis_client, router_pool, push_provider
) -> None:
    """A traversal-looking filename is sanitized and traversal paths are rejected before signing."""
    backend = FakeS3Backend()
    client, store = await _app_client(settings, db_engine, redis_client, router_pool, push_provider, backend)
    async with client:
        owner, owner_hdr = await _register_user(client, "presign-traversal@example.test")
        payload = b"x" * 64

        created = await client.post(
            "/drive/uploads",
            json={
                "purpose": "transfer",
                "size_bytes": len(payload),
                "sha256": _sha256_hex(payload),
                "filename": "../../../etc/passwd",
                "folder": "/Docs",
            },
            headers=owner_hdr,
        )
        assert created.status_code == 201, created.text
        object_key = _object_key_of(created.json()["upload"]["url"])
        assert ".." not in object_key
        assert "passwd" not in object_key
        assert object_key == f"{KEY_PREFIX}/u/{owner['id']}/transfer/{created.json()['file']['id']}"
        # Only the sanitized basename appears in the drive path, never in the S3 key.
        assert created.json()["file"]["path"] == "/Docs/passwd"

        for bad_path in ("/Docs/../../etc/passwd", "/Docs/./x", "/../x"):
            rejected = await client.post(
                "/drive/uploads",
                json={
                    "purpose": "transfer",
                    "size_bytes": len(payload),
                    "sha256": _sha256_hex(payload),
                    "filename": "x.txt",
                    "path": bad_path,
                },
                headers=owner_hdr,
            )
            assert rejected.status_code == 422, (bad_path, rejected.text)
            assert rejected.json()["code"] == "drive_invalid_path"
            assert "X-Amz-Signature" not in rejected.text

        assert backend.objects == {}
        await store.close()
