const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "test", version: "1.0.0" });

server.tool("raw", { arg: z.string() }, async ({ arg }) => {
  return { some: "raw", data: arg };
});

server.tool("formatted", { arg: z.string() }, async ({ arg }) => {
  return { content: [{ type: "text", text: arg }] };
});

// We need to call the tool handler manually to see what it returns or if it throws
// McpServer registers handlers internally, we can't easily call them directly without the protocol.
// But let's look at the source code of McpServer.tool

console.log(server._tools);
