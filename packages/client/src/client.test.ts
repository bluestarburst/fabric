import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { describe, expect, it, vi } from "vitest";
import { FabricClient } from "./client.js";

describe("FabricClient", () => {
  it("reads structured progressive-discovery results", async () => {
    const callTool = vi.fn().mockResolvedValue({
      content: [],
      isError: false,
      structuredContent: { revision: 7, items: [], nextCursor: null },
    });
    const client = FabricClient.fromConnectedClient({ callTool } as unknown as Client);

    await expect(client.searchTools("filesystem")).resolves.toEqual({
      revision: 7,
      items: [],
      nextCursor: null,
    });
    expect(callTool).toHaveBeenCalledWith(
      { name: "fabric_search_tools", arguments: { query: "filesystem" } },
      undefined,
      undefined,
    );
  });

  it("surfaces caller-visible MCP tool errors", async () => {
    const callTool = vi.fn().mockResolvedValue({
      content: [{ type: "text", text: "policy denied" }],
      isError: true,
    });
    const client = FabricClient.fromConnectedClient({ callTool } as unknown as Client);
    await expect(client.getTool("unsafe.tool")).rejects.toThrow("policy denied");
  });
});
