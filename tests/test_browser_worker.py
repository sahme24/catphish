"""The isolated browser stops a visit as soon as the app hangs up."""
import asyncio
from contextlib import asynccontextmanager

from threadline import browser_rpc, browser_worker, profiles, sandbox


def _serve(monkeypatch, tmp_path, visit, closed):
    @asynccontextmanager
    async def session():
        try:
            yield object()
        finally:
            closed.append(1)

    monkeypatch.setattr(sandbox, "browser_session", session)
    monkeypatch.setattr(sandbox, "detonate_bounded", visit)
    path = str(tmp_path / "b.sock")

    async def serve(reader, writer):
        try:
            await browser_worker._batch(reader, writer)
        finally:
            writer.close()

    return path, asyncio.start_unix_server(serve, path, limit=browser_rpc.MAX_REQUEST)


def _visit(client, url):
    return client.visit(url, 5000, profiles.DESKTOP, "", sandbox._blank_result())


def test_a_visit_ends_when_the_app_hangs_up(monkeypatch, tmp_path):
    closed = []

    async def go():
        opened, stopped = asyncio.Event(), asyncio.Event()

        async def slow(url, **kwargs):
            opened.set()
            try:
                await asyncio.sleep(30)
            finally:
                stopped.set()

        path, starting = _serve(monkeypatch, tmp_path, slow, closed)
        async with await starting:
            async def scan():
                async with browser_rpc.connect(path) as client:
                    await _visit(client, "https://example.org/")

            job = asyncio.create_task(scan())
            await asyncio.wait_for(opened.wait(), 5)
            job.cancel()
            await asyncio.wait_for(stopped.wait(), 2)
            while not closed:
                await asyncio.sleep(0.01)

    asyncio.run(asyncio.wait_for(go(), 10))
    assert closed == [1]


def test_several_visits_still_share_one_browser(monkeypatch, tmp_path):
    closed = []

    async def go():
        async def quick(url, **kwargs):
            await asyncio.sleep(0.01)
            return {**sandbox._blank_result(), "url": url}

        path, starting = _serve(monkeypatch, tmp_path, quick, closed)
        async with await starting:
            async with browser_rpc.connect(path) as client:
                for n in range(3):
                    url = f"https://example.org/{n}"
                    assert (await _visit(client, url))["url"] == url
                assert not closed

    asyncio.run(asyncio.wait_for(go(), 10))
