"""Read tools shipped switched off: listed and run only for requests that carry the explicit-grant header."""

from urllib.parse import quote

from mcp.server.fastmcp import FastMCP

from ..api_client import HecClient
from .exceptions import ExcId, ExcType
from ._common import READ_ONLY, ClientFactory, run_tool, single_result

GATED_TOOLS = ("hec_get_exception", "hec_list_scopes")


def register(mcp: FastMCP, client_factory: ClientFactory) -> None:
    @mcp.tool(annotations=READ_ONLY, meta={"requiresExplicitGrant": True})
    async def hec_get_exception(excType: ExcType, excId: ExcId) -> str:
        """Get one allow or block exception rule by id.

        [not yet tested with a live account]
        """

        async def action(client: HecClient):
            path = f"/v1.0/exceptions/{excType}/{quote(excId.strip(), safe='')}"
            return single_result(await client.request("GET", path))

        return await run_tool("hec_get_exception", client_factory, action)

    @mcp.tool(annotations=READ_ONLY, meta={"requiresExplicitGrant": True})
    async def hec_list_scopes() -> str:
        """List the farm:tenant scopes this API key covers (the values the scope parameter accepts).
        [not yet tested with a live account]"""

        async def action(client: HecClient):
            return {"scopes": await client.scopes()}

        return await run_tool("hec_list_scopes", client_factory, action)
