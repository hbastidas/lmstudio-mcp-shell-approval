#!/usr/bin/env node
"use strict";

/**
 * MCP Shell Server (stdio) with tool-based approval.
 *
 * Dependencies:
 *   - @modelcontextprotocol/sdk (official)
 * Everything else uses Node built-ins.
 */

const os = require("os");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");

const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");

// -------------------- Config --------------------

const REQUEST_TTL_MS = Number(process.env.MCP_REQUEST_TTL_MS || 3 * 60 * 1000);
const MAX_STDOUT_BYTES = Number(process.env.MCP_MAX_STDOUT_BYTES || 512 * 1024);
const MAX_STDERR_BYTES = Number(process.env.MCP_MAX_STDERR_BYTES || 512 * 1024);
const DEFAULT_TIMEOUT_S = Number(process.env.MCP_DEFAULT_TIMEOUT_S || 60);
const HARD_BLOCK_CRITICAL = String(process.env.MCP_HARD_BLOCK_CRITICAL || "0") === "1";

const server = new McpServer({
  name: "mcp-shell-with-approval",
  version: "1.0.0",
});

/**
 * In-memory request store (single-user desktop use).
 * Map<request_id, {type, payload, analysis, created_at, expires_at, executed}>
 */
const pending = new Map();

function now() {
  return Date.now();
}

function newId() {
  return crypto.randomBytes(16).toString("hex");
}

function truncateBytes(buf, maxBytes) {
  if (buf.length <= maxBytes) return buf;
  return buf.subarray(0, maxBytes);
}

function normalizeCwd(cwd) {
  if (!cwd) return process.cwd();
  return path.resolve(String(cwd));
}

function isLikelyDangerous(cmd) {
  const reasons = [];
  const c = String(cmd || "").trim();

  if (!c) {
    return { risk: "high", reasons: ["Empty command"] };
  }

  const lc = c.toLowerCase();

  const chainCount =
    (c.match(/&&/g) || []).length +
    (c.match(/\|\|/g) || []).length +
    (c.match(/;/g) || []).length +
    (c.match(/\|/g) || []).length;

  if (chainCount >= 2) reasons.push("Command chaining/piping is complex (higher risk)");
  if (/\beval\b/.test(lc)) reasons.push("Uses eval");
  if (/\b(base64|openssl)\b/.test(lc) && /\b-d\b/.test(lc)) reasons.push("Decoding payloads (base64/openssl -d) can hide intent");

  // sudo always critical
  if (/\bsudo\b/.test(lc)) reasons.push("Uses sudo (privilege escalation)");

  // destructive primitives
  if (/\brm\b/.test(lc)) {
    if (/\s-r[fF]\b/.test(lc) || /\s--recursive\b/.test(lc) || /\s--force\b/.test(lc)) {
      reasons.push("rm with recursive/force flags");
    } else {
      reasons.push("rm deletes files");
    }
    if (/\brm\b.*\s\/\s*$/.test(lc) || /\brm\b.*\s\/\*/.test(lc)) reasons.push("rm targeting / or /.*");
    if (/\brm\b.*\s~\b/.test(lc) || /\brm\b.*\s~\//.test(lc)) reasons.push("rm targeting home directory");
  }

  if (/\bmkfs(\.| )|\bmkfs\b|\bwipefs\b|\bfdisk\b|\bparted\b|\bdd\b/.test(lc)) {
    reasons.push("Disk formatting/partitioning/imaging tool detected (mkfs/wipefs/fdisk/parted/dd)");
  }

  if (/\bshutdown\b|\breboot\b|\bpoweroff\b/.test(lc)) reasons.push("System power control (shutdown/reboot/poweroff)");
  if (/\bsystemctl\b/.test(lc) && /\b(stop|disable|mask)\b/.test(lc)) reasons.push("systemctl stop/disable/mask can break services");
  if (/\biptables\b|\bnft\b|\bufw\b/.test(lc)) reasons.push("Firewall/network rules modification");
  if ((/\bchown\b|\bchmod\b/.test(lc)) && (/\s--recursive\b|\s-\w*r\w*\b/.test(lc))) {
    reasons.push("Recursive permission/ownership change");
  }

  // curl|sh patterns
  if (/\bcurl\b/.test(lc) || /\bwget\b/.test(lc)) {
    if (/\|\s*(sh|bash|zsh)\b/.test(lc)) reasons.push("Downloads and pipes to shell (curl|sh / wget|sh)");
    if (/<\s*\(\s*curl\b/.test(lc) || /bash\s*<\s*\(\s*curl\b/.test(lc)) reasons.push("Process substitution with curl (bash <(curl ...))");
  }

  if (/[>]{1,2}\s*\/(etc|bin|sbin|usr\/bin|usr\/sbin|lib|lib64)\b/.test(lc)) {
    reasons.push("Redirecting output into system directories (/etc,/usr/bin,...)");
  }

  if (/: *\(\) *\{ *: *\| *: *& *\} *; *:/.test(c)) reasons.push("Fork bomb pattern detected");

  let risk = "low";
  if (reasons.length === 0) risk = "low";
  else risk = "high";

  const criticalSignals = [
    "Uses sudo (privilege escalation)",
    "Disk formatting/partitioning/imaging tool detected (mkfs/wipefs/fdisk/parted/dd)",
    "rm with recursive/force flags",
    "Downloads and pipes to shell (curl|sh / wget|sh)",
    "Fork bomb pattern detected",
    "System power control (shutdown/reboot/poweroff)",
  ];

  if (reasons.some((r) => criticalSignals.includes(r))) risk = "critical";

  if (risk === "high") {
    const mild = reasons.every((r) =>
      [
        "Command chaining/piping is complex (higher risk)",
        "Uses eval",
        "Decoding payloads (base64/openssl -d) can hide intent",
        "rm deletes files",
      ].includes(r)
    );
    if (mild) risk = "medium";
  }

  return { risk, reasons };
}

function storeRequest(type, payload, analysis) {
  const request_id = newId();
  const created_at = now();
  const expires_at = created_at + REQUEST_TTL_MS;

  pending.set(request_id, {
    request_id,
    type,
    payload,
    analysis,
    created_at,
    expires_at,
    executed: false,
  });

  return { request_id, created_at, expires_at };
}

function getAndValidateRequest(request_id, expectedType) {
  const req = pending.get(request_id);
  if (!req) throw new Error("Unknown request_id");
  if (req.type !== expectedType) throw new Error(`request_id is not of type ${expectedType}`);
  if (req.executed) throw new Error("request_id already executed");
  if (now() > req.expires_at) {
    pending.delete(request_id);
    throw new Error("request_id expired");
  }
  return req;
}

async function execCommand({ cmd, cwd, timeout_s }) {
  const actualCwd = normalizeCwd(cwd);
  const timeoutMs = Math.max(1, Number(timeout_s || DEFAULT_TIMEOUT_S)) * 1000;

  return await new Promise((resolve) => {
    const child = spawn("bash", ["-lc", cmd], {
      cwd: actualCwd,
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdoutChunks = [];
    let stderrChunks = [];
    let stdoutLen = 0;
    let stderrLen = 0;

    const killTimer = setTimeout(() => {
      child.kill("SIGKILL");
    }, timeoutMs);

    child.stdout.on("data", (d) => {
      const b = Buffer.from(d);
      if (stdoutLen < MAX_STDOUT_BYTES) {
        const slice = truncateBytes(b, MAX_STDOUT_BYTES - stdoutLen);
        stdoutChunks.push(slice);
        stdoutLen += slice.length;
      }
    });

    child.stderr.on("data", (d) => {
      const b = Buffer.from(d);
      if (stderrLen < MAX_STDERR_BYTES) {
        const slice = truncateBytes(b, MAX_STDERR_BYTES - stderrLen);
        stderrChunks.push(slice);
        stderrLen += slice.length;
      }
    });

    child.on("close", (code, signal) => {
      clearTimeout(killTimer);
      resolve({
        cwd: actualCwd,
        exitCode: code,
        signal: signal || null,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        truncated: {
          stdout: stdoutLen >= MAX_STDOUT_BYTES,
          stderr: stderrLen >= MAX_STDERR_BYTES,
        },
      });
    });
  });
}

function safeWriteFileAtomic(targetPath, content, mode) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });

  if (mode === "append") {
    fs.appendFileSync(targetPath, content, { encoding: "utf8" });
    return { wrote: "append", path: targetPath };
  }

  const tmp = path.join(
    dir,
    `.${path.basename(targetPath)}.tmp.${crypto.randomBytes(6).toString("hex")}`
  );

  fs.writeFileSync(tmp, content, { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmp, targetPath);
  return { wrote: "overwrite", path: targetPath };
}

// -------------------- Tools --------------------

server.tool(
  "propose_command",
  {
    cmd: { type: "string", description: "Shell command to propose (not executed yet)." },
    cwd: { type: "string", description: "Working directory (optional)." },
    timeout_s: { type: "number", description: "Timeout in seconds (optional)." },
  },
  async ({ cmd, cwd, timeout_s }) => {
    const analysis = isLikelyDangerous(cmd);
    const record = storeRequest(
      "command",
      { cmd: String(cmd), cwd: cwd ? String(cwd) : null, timeout_s: timeout_s ?? null },
      analysis
    );

    return {
      request_id: record.request_id,
      requires_approval: true,
      risk_level: analysis.risk,
      reasons: analysis.reasons,
      proposed: {
        cmd: String(cmd),
        cwd: cwd ? normalizeCwd(cwd) : process.cwd(),
        timeout_s: Number(timeout_s || DEFAULT_TIMEOUT_S),
      },
      expires_at: new Date(record.expires_at).toISOString(),
      note: "Call approve_command with request_id to execute exactly this proposed command. No mutations allowed.",
    };
  }
);

server.tool(
  "approve_command",
  {
    request_id: { type: "string", description: "The request_id returned by propose_command." },
  },
  async ({ request_id }) => {
    const req = getAndValidateRequest(String(request_id), "command");

    if (HARD_BLOCK_CRITICAL && req.analysis.risk === "critical") {
      req.executed = true;
      return {
        request_id: req.request_id,
        executed: false,
        blocked: true,
        risk_level: req.analysis.risk,
        reasons: req.analysis.reasons,
        message: "Blocked by MCP_HARD_BLOCK_CRITICAL=1",
      };
    }

    req.executed = true;
    const result = await execCommand(req.payload);

    return {
      request_id: req.request_id,
      executed: true,
      risk_level: req.analysis.risk,
      reasons: req.analysis.reasons,
      result,
    };
  }
);

server.tool(
  "propose_write_file",
  {
    path: { type: "string", description: "Absolute or relative file path to write." },
    content: { type: "string", description: "File content to write." },
    mode: { type: "string", description: "overwrite|append (default overwrite)" },
  },
  async ({ path: p, content, mode }) => {
    const targetPath = path.resolve(String(p));
    const m = String(mode || "overwrite").toLowerCase();
    if (!['overwrite', 'append'].includes(m)) {
      throw new Error("mode must be overwrite or append");
    }

    const preview = String(content).slice(0, 4000);

    const reasons = ["File write requested (always requires approval)"];
    const homeSsh = path.resolve(os.homedir(), ".ssh");
    if (targetPath.startsWith(homeSsh + path.sep) || targetPath === homeSsh) reasons.push("Targets ~/.ssh (sensitive)");
    if (targetPath === "/etc" || targetPath.startsWith("/etc/")) reasons.push("Targets /etc (system config)");
    if (targetPath === "/usr" || targetPath.startsWith("/usr/")) reasons.push("Targets /usr (system files)");

    const analysis = { risk: "high", reasons };

    const record = storeRequest(
      "write_file",
      { targetPath, content: String(content), mode: m },
      analysis
    );

    return {
      request_id: record.request_id,
      requires_approval: true,
      risk_level: analysis.risk,
      reasons: analysis.reasons,
      proposed: {
        path: targetPath,
        mode: m,
        bytes: Buffer.byteLength(String(content), "utf8"),
        content_preview: preview,
      },
      expires_at: new Date(record.expires_at).toISOString(),
      note: "Call approve_write_file with request_id to write exactly this content. No mutations allowed.",
    };
  }
);

server.tool(
  "approve_write_file",
  {
    request_id: { type: "string", description: "The request_id returned by propose_write_file." },
  },
  async ({ request_id }) => {
    const req = getAndValidateRequest(String(request_id), "write_file");
    req.executed = true;

    const { targetPath, content, mode } = req.payload;
    const out = safeWriteFileAtomic(targetPath, content, mode);

    return {
      request_id: req.request_id,
      written: true,
      risk_level: req.analysis.risk,
      reasons: req.analysis.reasons,
      result: out,
    };
  }
);

server.tool(
  "read_file",
  {
    path: { type: "string", description: "File path to read." },
  },
  async ({ path: p }) => {
    const targetPath = path.resolve(String(p));
    const data = fs.readFileSync(targetPath, "utf8");
    return {
      path: targetPath,
      bytes: Buffer.byteLength(data, "utf8"),
      content: data,
    };
  }
);

server.tool(
  "list_dir",
  {
    path: { type: "string", description: "Directory path to list." },
  },
  async ({ path: p }) => {
    const targetPath = path.resolve(String(p));
    const entries = fs.readdirSync(targetPath, { withFileTypes: true }).map((d) => ({
      name: d.name,
      type: d.isDirectory() ? "dir" : d.isFile() ? "file" : d.isSymbolicLink() ? "symlink" : "other",
    }));
    return { path: targetPath, entries };
  }
);

// -------------------- Start --------------------

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
