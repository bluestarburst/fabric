#!/usr/bin/env node

import { createInterface } from "node:readline";

const input = createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

input.on("line", (line) => {
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return;
  }

  if (!Object.hasOwn(message, "id")) {
    return;
  }

  const result = handle(message.method, message.params ?? {});
  process.stdout.write(`${JSON.stringify({
    jsonrpc: "2.0",
    id: message.id,
    ...(result.error ? { error: result.error } : { result: result.value }),
  })}\n`);
});

function handle(method, params) {
  switch (method) {
    case "initialize":
      return {
        value: {
          protocolVersion: params.protocolVersion ?? "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "fabric-e2e-provider", version: "1.0.0" },
        },
      };
    case "ping":
      return { value: {} };
    case "tools/list":
      return {
        value: {
          tools: [{
            name: "e2e.echo",
            title: "Hosted E2E Echo",
            description: "Echoes structured input from a remote Fabric provider.",
            inputSchema: {
              type: "object",
              properties: { message: { type: "string" } },
              required: ["message"],
              additionalProperties: false,
            },
            outputSchema: {
              type: "object",
              properties: {
                echo: {
                  type: "object",
                  properties: { message: { type: "string" } },
                  required: ["message"],
                },
              },
              required: ["echo"],
            },
            annotations: {
              readOnlyHint: true,
              destructiveHint: false,
              idempotentHint: true,
              openWorldHint: false,
            },
          }],
          nextCursor: null,
        },
      };
    case "tools/call": {
      if (params.name !== "e2e.echo") {
        return {
          error: {
            code: -32602,
            message: `Unknown tool: ${String(params.name)}`,
          },
        };
      }
      if (process.argv.includes("--check-test-caller") &&
          (params._meta?.["app.openrtc.fabric/callerIdentity"] !== "synthetic-session" ||
           params._meta?.["app.openrtc.fabric/caller.v1"])) {
        return { error: { code: -32602, message: "Incorrect caller metadata" } };
      }
      const echo = params.arguments ?? {};
      return {
        value: {
          content: [{ type: "text", text: JSON.stringify(echo) }],
          structuredContent: { echo },
          isError: false,
        },
      };
    }
    default:
      return {
        error: {
          code: -32601,
          message: `Method not found: ${String(method)}`,
        },
      };
  }
}
