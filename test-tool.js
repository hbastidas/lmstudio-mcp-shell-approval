const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({
  name: "test",
  version: "1.0.0",
});

try {
  server.tool(
    "propose_command",
    "Description here",
    {
      cmd: z.string().describe("Shell command"),
    },
    async ({ cmd }) => {
      return { content: [{ type: "text", text: cmd }] };
    }
  );
  console.log("Success with description!");
} catch (e) {
  console.log("Failed with description:", e.message);
}

try {
  const server2 = new McpServer({ name: "test2", version: "1" });
  server2.tool(
    "propose_command",
    {
      cmd: z.string().describe("Shell command"),
    },
    async ({ cmd }) => {
      return { content: [{ type: "text", text: cmd }] };
    }
  );
  console.log("Success without description!");
} catch (e) {
  console.log("Failed without description:", e.message);
}
