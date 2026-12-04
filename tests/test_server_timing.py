"""Server-Timing spans reach the header from sync endpoints run in the thread pool."""
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.server_timing import ServerTimingMiddleware, span, timed


@timed("referent")
def _check():
    return None


def test_spans_from_threadpool_endpoint_reach_the_header():
    app = FastAPI()
    app.add_middleware(ServerTimingMiddleware)

    @app.get("/")
    def endpoint():  # sync: runs in the thread pool
        with span("roots"):
            _check()
        _check()
        return {"ok": True}

    header = TestClient(app).get("/").headers["server-timing"]
    names = [part.split(";")[0].strip() for part in header.split(",")]
    assert names[0] == "total" and set(names) == {"total", "referent", "roots"}


def test_span_is_a_no_op_without_the_middleware():
    with span("roots"):
        assert _check() is None


def test_parts_are_exclusive_and_never_exceed_the_total():
    import time as _time

    app = FastAPI()
    app.add_middleware(ServerTimingMiddleware)

    @app.get("/")
    def endpoint():
        with span("execute"):
            _time.sleep(0.02)
            with span("commit"):
                _time.sleep(0.03)
        return {}

    header = TestClient(app).get("/").headers["server-timing"]
    parts = {p.split(";")[0].strip(): float(p.split("dur=")[1]) for p in header.split(",")}
    assert 20 <= parts["execute"] < 29 and 30 <= parts["commit"] < 39
    assert parts["execute"] + parts["commit"] <= parts["total"]
