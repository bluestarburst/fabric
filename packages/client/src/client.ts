import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type {
  ArtifactProposal,
  CatalogPage,
  ProposalKind,
  ToolDescriptor,
  ToolResult,
} from "./generated/index.js";

export interface FabricHttpOptions {
  headers?: Readonly<Record<string, string>>;
}

export interface SearchToolsOptions {
  cursor?: string;
  limit?: number;
}

export interface FabricToolCall {
  toolId: string;
  descriptorDigest: string;
  input: unknown;
  idempotencyKey: string;
  deadlineMs?: number;
  providerId?: string;
  runtimeInstanceId?: string;
  leaseRevision?: number;
  approvalProof?: string;
}

export interface ArtifactProposalInput {
  kind: ProposalKind;
  title: string;
  manifest: Record<string, unknown>;
  sourceId: string;
  sourceUri?: string;
}

export class FabricClient {
  readonly #client: Client;

  private constructor(client: Client) {
    this.#client = client;
  }

  static async connectHttp(url: string | URL, options: FabricHttpOptions = {}): Promise<FabricClient> {
    const client = new Client({ name: "@openrtc/fabric", version: "0.1.0" }, { capabilities: {} });
    const transport = new StreamableHTTPClientTransport(
      new URL(url),
      options.headers === undefined ? {} : { requestInit: { headers: { ...options.headers } } },
    );
    await client.connect(transport);
    return new FabricClient(client);
  }

  static fromConnectedClient(client: Client): FabricClient {
    return new FabricClient(client);
  }

  async close(): Promise<void> {
    await this.#client.close();
  }

  async searchTools(query: string, options: SearchToolsOptions = {}): Promise<CatalogPage<ToolDescriptor>> {
    return this.#callStructured<CatalogPage<ToolDescriptor>>("fabric_search_tools", compact({ query, ...options }));
  }

  async getTool(toolId: string, descriptorDigest?: string): Promise<ToolDescriptor | null> {
    return this.#callStructured<ToolDescriptor | null>("fabric_get_tool", compact({ toolId, descriptorDigest }));
  }

  async callTool(call: FabricToolCall, signal?: AbortSignal): Promise<ToolResult> {
    return this.#callStructured<ToolResult>("fabric_call_tool", compact(call), signal);
  }

  async proposeArtifact(input: ArtifactProposalInput): Promise<ArtifactProposal> {
    return this.#callStructured<ArtifactProposal>("fabric_propose_artifact", compact(input));
  }

  async getProposal(proposalId: string): Promise<ArtifactProposal | null> {
    return this.#callStructured<ArtifactProposal | null>("fabric_get_proposal", { proposalId });
  }

  async #callStructured<T>(name: string, args: Record<string, unknown>, signal?: AbortSignal): Promise<T> {
    const result = await this.#client.callTool({ name, arguments: args }, undefined, signal === undefined ? undefined : { signal });
    if (result.isError === true) {
      const content = Array.isArray(result.content) ? result.content : [];
      const first = content.find(isTextContent);
      throw new Error(first === undefined ? `Fabric tool ${name} failed` : first.text);
    }
    if (result.structuredContent === undefined) {
      throw new Error(`Fabric tool ${name} returned no structuredContent`);
    }
    return result.structuredContent as T;
  }
}

function compact<T extends object>(value: T): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined));
}

function isTextContent(value: unknown): value is { type: "text"; text: string } {
  return typeof value === "object" && value !== null && "type" in value && value.type === "text" && "text" in value && typeof value.text === "string";
}
