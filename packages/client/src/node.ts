import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, type StdioServerParameters } from "@modelcontextprotocol/sdk/client/stdio.js";
import { FabricClient } from "./client.js";

export async function connectFabricStdio(
  parameters: StdioServerParameters = { command: "fabric", args: ["mcp", "--transport", "stdio"] },
): Promise<FabricClient> {
  const client = new Client({ name: "@openrtc/fabric-node", version: "0.1.0" }, { capabilities: {} });
  await client.connect(new StdioClientTransport(parameters));
  return FabricClient.fromConnectedClient(client);
}
