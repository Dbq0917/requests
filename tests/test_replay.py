"""Tests for replayable spooling request bodies."""

import io

import pytest
from urllib3.exceptions import ProtocolError

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import UnrewindableBodyError
from requests.models import PreparedRequest
from requests.replay import (
    ReplayableBody,
    replay_request_body,
)
from tests.testserver.server import RedirectRecordingServer


def chunked_payload(payload, chunk_size=4096):
    for start in range(0, len(payload), chunk_size):
        yield payload[start : start + chunk_size]


def test_small_body_stays_in_memory_and_replays():
    body = ReplayableBody(chunked_payload(b"a" * 128), spool_threshold=1024 * 1024)

    assert b"".join(body) == b"a" * 128
    assert body.recorded_size == 128
    assert body.spooled_to_disk is False
    assert body.replayable is True

    body.replay()
    assert b"".join(body) == b"a" * 128

    # The generic rewind path uses seek(0), which must replay as well.
    body.seek(0)
    assert body.read() == b"a" * 128
    body.close()


def test_large_body_spills_to_disk_and_replays():
    payload = b"b" * (3 * 1024 * 1024)
    body = ReplayableBody(chunked_payload(payload), spool_threshold=256 * 1024)

    assert b"".join(body) == payload
    assert body.spooled_to_disk is True
    assert body.recorded_size == len(payload)

    body.replay()
    assert b"".join(body) == payload

    body.close()
    assert body._spool._file.closed is True


def test_body_over_replay_limit_is_sent_once_but_refuses_replay():
    body = ReplayableBody(
        chunked_payload(b"c" * 10000, chunk_size=1024),
        spool_threshold=1024,
        max_replay_size=100,
    )

    # The first send still delivers the whole live body.
    assert b"".join(body) == b"c" * 10000
    assert body.replayable is False

    with pytest.raises(UnrewindableBodyError, match="exceeds"):
        body.replay()
    with pytest.raises(UnrewindableBodyError, match="exceeds"):
        body.seek(0)

    body.close()


def test_interrupted_generation_invalidates_partial_buffer():
    body = ReplayableBody(chunked_payload(b"d" * 100000, chunk_size=4096))

    body.read(4096)
    body.read(4096)
    assert body.generation == 1
    assert body._state == "recording"

    body.mark_interrupted()

    assert body._state == "invalid"
    with pytest.raises(UnrewindableBodyError):
        body.replay()
    with pytest.raises(UnrewindableBodyError):
        body.before_send()
    with pytest.raises(UnrewindableBodyError):
        body.read()

    body.close()


def test_send_attempt_invalidates_generation_on_error():
    body = ReplayableBody(chunked_payload(b"e" * 100000))

    with pytest.raises(RuntimeError, match="timeout"):
        with body.send_attempt():
            body.read(65536)
            body.read(65536)
            raise RuntimeError("simulated timeout")

    assert body._state == "invalid"
    body.close()


def test_successful_attempt_keeps_complete_recording():
    body = ReplayableBody(chunked_payload(b"f" * 5000))

    with body.send_attempt():
        assert b"".join(body) == b"f" * 5000

    assert body._state == "recorded"
    assert body.replayable is True
    body.close()


def test_close_is_idempotent_and_blocks_replay():
    body = ReplayableBody(chunked_payload(b"g" * 10))
    b"".join(body)
    body.close()
    body.close()
    with pytest.raises(UnrewindableBodyError):
        body.replay()


def test_replay_request_body_falls_back_to_file_seek():
    prepared = PreparedRequest()
    prepared.prepare(
        method="POST",
        url="http://example.com/upload",
        data=io.BytesIO(b"abcdefghij"),
    )
    assert prepared._body_position == 0

    prepared.body.read(4)
    assert prepared.body.tell() == 4

    replay_request_body(prepared)
    assert prepared.body.tell() == 0
    assert prepared.body.read() == b"abcdefghij"


class _FakeConnection:
    def __init__(self, fail_after_chunks):
        self._fail_after_chunks = fail_after_chunks
        self.urlopen_calls = 0

    def urlopen(self, **kwargs):
        self.urlopen_calls += 1
        body = kwargs["body"]
        for _ in range(self._fail_after_chunks):
            body.read(65536)
        raise ProtocolError("simulated broken connection")


def test_adapter_send_invalidates_generation_when_send_fails(monkeypatch):
    prepared = requests.Request(
        "POST",
        "http://example.com/upload",
        data=chunked_payload(b"h" * (1024 * 1024), chunk_size=64 * 1024),
    ).prepare()
    replay_body = prepared.body
    assert isinstance(replay_body, ReplayableBody)

    adapter = HTTPAdapter()
    fake_conn = _FakeConnection(fail_after_chunks=2)
    monkeypatch.setattr(
        adapter,
        "get_connection_with_tls_context",
        lambda *args, **kwargs: fake_conn,
    )

    with pytest.raises(RequestsConnectionError):
        adapter.send(prepared, timeout=5)

    assert fake_conn.urlopen_calls == 1
    assert replay_body._state == "invalid"
    with pytest.raises(UnrewindableBodyError):
        replay_body.replay()


def test_streaming_response_releases_spool_on_close():
    server = RedirectRecordingServer(requests_to_handle=1)
    payload = b"i" * (2 * 1024 * 1024)

    with server as (host, port):
        session = requests.Session()
        try:
            response = session.post(
                f"http://{host}:{port}/whatever",
                data=chunked_payload(payload, chunk_size=32 * 1024),
                stream=True,
                timeout=30,
            )
            replay_body = response.request.body
            assert isinstance(replay_body, ReplayableBody)
            assert replay_body.spooled_to_disk is True
            # The response is still open: the request spool is retained.
            assert replay_body._state != "closed"
            assert replay_body._spool._file.closed is False

            response.close()

            assert replay_body._state == "closed"
            assert replay_body._spool._file.closed is True
        finally:
            session.close()

    assert [size for _, size in server.records] == [len(payload)]
