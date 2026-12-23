"""Change requests are sent once; unclear outcomes say so. New tools are gated."""

import httpx
import pytest

from avanan_mcp import explicit
from avanan_mcp.server import create_mcp_server
from test_api_client import FakeApi, _call, envelope

WRITES = [
    ("hec_quarantine_events", {"eventIds": ["e1"]}),
    ("hec_restore_emails", {"entityIds": ["m1"]}),
    ("hec_add_exception", {"excType": "whitelist", "senderEmail": "a@example.com"}),
    ("hec_update_exception", {"excType": "blacklist", "excId": "1", "comment": "x"}),
    ("hec_delete_exception", {"excType": "whitelist", "excId": "1"}),
]


def _reply(kind):
    def reply(request):
        if kind == "timeout":
            raise httpx.ReadTimeout("slow")
        if kind == "disconnect":
            raise httpx.RemoteProtocolError("closed")
        if kind == "3xx":
            return httpx.Response(302, headers={"location": "https://other.example/x"})
        if kind == "empty":
            return httpx.Response(200)
        if kind == "html":
            return httpx.Response(200, text="<html>ok</html>")
        return httpx.Response(int(kind), json={"message": "boom"})

    return reply


@pytest.mark.parametrize("tool,args", WRITES)
@pytest.mark.parametrize("kind", ["timeout", "disconnect", "3xx", "empty", "html", "500", "502", "503", "408"])
async def test_unknown_outcome_sent_once(monkeypatch, tool, args, kind):
    fake = FakeApi(_reply(kind))
    result = await _call(monkeypatch, fake, tool, args)
    assert len(fake.api()) == 1
    err = result["error"]
    assert err["retryable"] is False
    assert "may already have been carried out" in err["message"]


@pytest.mark.parametrize("tool,args", WRITES)
async def test_429_not_carried_out_retryable(monkeypatch, tool, args):
    fake = FakeApi(_reply("429"))
    result = await _call(monkeypatch, fake, tool, args)
    assert len(fake.api()) == 1
    assert result["error"]["retryable"] is True
    assert result["error"]["message"].startswith("Not carried out")


async def test_4xx_gives_vendor_reason(monkeypatch):
    fake = FakeApi(lambda r: httpx.Response(400, json={"responseEnvelope": {"responseText": "bad sender"}}))
    result = await _call(monkeypatch, fake, "hec_add_exception", WRITES[2][1])
    assert "bad sender" in result["error"]["message"] and result["error"]["retryable"] is False


async def test_read_post_still_retries(monkeypatch):
    replies = iter([httpx.Response(503), httpx.Response(200, json=envelope([]))])
    fake = FakeApi(lambda r: next(replies))
    await _call(monkeypatch, fake, "hec_query_events", {})
    assert len(fake.api()) == 2


async def _list(headers):
    import asyncio

    mcp = create_mcp_server()
    tok = explicit.request_ctx.set(type("C", (), {"request": type("R", (), {"headers": headers})()})())
    try:
        from mcp import types

        h = mcp._mcp_server.request_handlers
        res = await h[types.ListToolsRequest](types.ListToolsRequest(method="tools/list"))
        called = await h[types.CallToolRequest](
            types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(name="hec_list_scopes", arguments={}))
        )
        return res.root.tools, called.root
    finally:
        explicit.request_ctx.reset(tok)


async def test_new_tools_hidden_without_header():
    tools, called = await _list({})
    names = {t.name for t in tools}
    assert "hec_get_exception" not in names and "hec_list_scopes" not in names
    assert called.isError and "Unknown tool" in called.content[0].text


async def test_new_tools_listed_with_header():
    tools, called = await _list({explicit.HEADER: "1"})
    marked = {t.name: t.meta for t in tools if t.name in ("hec_get_exception", "hec_list_scopes")}
    assert set(marked) == {"hec_get_exception", "hec_list_scopes"}
    assert all(m.get("requiresExplicitGrant") is True for m in marked.values())
