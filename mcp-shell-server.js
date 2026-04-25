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

const { z } = require("zod");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");

// -------------------- Config --------------------

const REQUEST_TTL_MS = Number(process.env.MCP_REQUEST_TTL_MS || 30 * 60 * 1000); // 30 minutes
const MAX_STDOUT_BYTES = Number(process.env.MCP_MAX_STDOUT_BYTES || 512 * 1024);
const MAX_STDERR_BYTES = Number(process.env.MCP_MAX_STDERR_BYTES || 512 * 1024);
const DEFAULT_TIMEOUT_S = Number(process.env.MCP_DEFAULT_TIMEOUT_S || 60);
const HARD_BLOCK_CRITICAL = String(process.env.MCP_HARD_BLOCK_CRITICAL || "0") === "1";

let sudoPasswordCache = process.env.MCP_SUDO_PASSWORD || "";

async function getSudoPasswordAsync(actionContext) {
  if (sudoPasswordCache) return sudoPasswordCache;
  return new Promise((resolve, reject) => {
    const { exec } = require("child_process");
    const safeContext = actionContext ? actionContext.replace(/"/g, '\\"') : "Unknown Action";
    
    exec(`zenity --entry --hide-text --title="MCP Shell Server" --text="Password for: ${safeContext}"`, { 
      encoding: "utf8", 
      env: { ...process.env, DISPLAY: process.env.DISPLAY || ":0" }
    }, (error, stdout, stderr) => {
      if (error) {
        if (error.code === 1 || error.signal === 'SIGTERM') {
          return reject(new Error("Sudo authentication cancelled by user via graphical prompt."));
        }
        return reject(new Error(`Failed to launch graphical prompt (Zenity): ${error.message}. Are you running this in a GUI environment?`));
      }
      sudoPasswordCache = stdout.trim();
      resolve(sudoPasswordCache);
    });
  });
}

const server = new McpServer({
  name: "mcp-shell-with-approval",
  version: "1.0.0",
});

const PENDING_FILE = path.join(os.tmpdir(), "mcp_shell_pending.json");

function loadPending() {
  try {
    if (fs.existsSync(PENDING_FILE)) {
      const data = fs.readFileSync(PENDING_FILE, "utf8");
      return new Map(Object.entries(JSON.parse(data)));
    }
  } catch (e) {}
  return new Map();
}

function savePending(map) {
  try {
    const obj = Object.fromEntries(map);
    fs.writeFileSync(PENDING_FILE, JSON.stringify(obj, null, 2), "utf8");
  } catch (e) {}
}

function now() {
  return Date.now();
}

function newId() {
  return crypto.randomBytes(16).toString("hex");
}

function formatResult(obj) {
  return { content: [{ type: "text", text: JSON.stringify(obj, null, 2) }] };
}

function truncateBytes(buf, maxBytes) {
  if (buf.length <= maxBytes) return buf;
  return buf.subarray(0, maxBytes);
}

function resolvePath(p) {
  let str = String(p);
  if (str.startsWith("~/")) {
    str = path.join(os.homedir(), str.slice(2));
  } else if (str === "~") {
    str = os.homedir();
  }
  return path.resolve(str);
}

function normalizeCwd(cwd) {
  if (!cwd) return process.cwd();
  const resolved = resolvePath(cwd);
  if (!fs.existsSync(resolved)) {
    return process.cwd(); // Fallback to host cwd if LLM hallucinates a container path
  }
  return resolved;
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
  const pending = loadPending();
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
  
  savePending(pending);
  return { request_id, created_at, expires_at };
}

function getAndValidateRequest(request_id, expectedType) {
  const pending = loadPending();
  const req = pending.get(request_id);
  if (!req) throw new Error("Unknown request_id");
  if (req.type !== expectedType) throw new Error(`request_id is not of type ${expectedType}`);
  if (req.executed) throw new Error("request_id already executed");
  if (now() > req.expires_at) {
    pending.delete(request_id);
    savePending(pending);
    throw new Error("request_id expired");
  }
  return req;
}

async function execCommand({ cmd, cwd, timeout_s, stdin_input }) {
  const actualCwd = normalizeCwd(cwd);
  const timeoutMs = Math.max(1, Number(timeout_s || DEFAULT_TIMEOUT_S)) * 1000;

  // Forzar que sudo siempre lea de stdin para que espere por nuestra contraseña inyectada
  let finalCmd = cmd;
  if (/\bsudo\b/.test(finalCmd) && !/\bsudo\s+-S\b/.test(finalCmd)) {
    finalCmd = finalCmd.replace(/\bsudo\b/g, "sudo -S");
  }

  return await new Promise((resolve) => {
    const child = spawn("bash", ["-lc", finalCmd], {
      cwd: actualCwd,
      env: process.env,
      stdio: ["pipe", "pipe", "pipe"],
    });

    let stdoutChunks = [];
    let stderrChunks = [];
    let stdoutLen = 0;
    let stderrLen = 0;

    let killTimer;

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

    child.on("error", (err) => {
      if (killTimer) clearTimeout(killTimer);
      resolve({
        cwd: actualCwd,
        exitCode: -1,
        signal: null,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: `Failed to start process: ${err.message}\n(Hint: Does the 'cwd' directory exist on the HOST machine?)`,
        truncated: { stdout: false, stderr: false },
      });
    });

    child.on("close", (code, signal) => {
      if (killTimer) clearTimeout(killTimer);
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

    // Handle stdin asynchronously without missing events
    (async () => {
      try {
        if (typeof stdin_input === "string" && stdin_input.trim().length > 0) {
          child.stdin.write(stdin_input + "\n");
        } else if (/\bsudo\b/.test(finalCmd)) {
          const pwd = await getSudoPasswordAsync(`command execution\n\n${finalCmd}`);
          if (pwd) child.stdin.write(pwd + "\n");
        }
        child.stdin.end();

        // Start timeout ONLY after authentication is complete
        killTimer = setTimeout(() => {
          child.kill("SIGKILL");
        }, timeoutMs);
      } catch (authErr) {
        if (killTimer) clearTimeout(killTimer);
        child.kill("SIGKILL");
        resolve({
          cwd: actualCwd,
          exitCode: -1,
          signal: null,
          stdout: "",
          stderr: authErr.message,
          truncated: { stdout: false, stderr: false },
        });
      }
    })();
  });
}

const { execSync } = require("child_process");

async function safeWriteFileAtomic(targetPath, content, mode) {
  const dir = path.dirname(targetPath);
  
  try {
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  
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
  } catch (e) {
    if (e.code === "EACCES") {
      let pwd;
      try {
        pwd = await getSudoPasswordAsync(`write file to protected path\n\n${targetPath}`);
      } catch (authErr) {
        throw new Error(`EACCES: ${authErr.message}`);
      }
      if (!pwd) throw new Error("EACCES: Sudo password required but not provided.");
      
      const tmp = path.join(os.tmpdir(), `mcp_sudo_tmp_${crypto.randomBytes(6).toString("hex")}`);
      fs.writeFileSync(tmp, content, { encoding: "utf8" });
      try {
        const cmd = mode === "append" 
          ? `sudo -S sh -c 'cat "${tmp}" >> "${targetPath}"'`
          : `sudo -S cp "${tmp}" "${targetPath}"`;
        execSync(cmd, { input: pwd + "\n", stdio: ["pipe", "ignore", "pipe"] });
        fs.unlinkSync(tmp);
        return { wrote: mode, path: targetPath, note: "Used sudo to bypass EACCES" };
      } catch (sudoErr) {
        if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
        throw new Error(`Sudo write failed: ${sudoErr.stderr ? sudoErr.stderr.toString() : sudoErr.message}`);
      }
    }
    throw e;
  }
}

// -------------------- Tools --------------------

server.tool(
  "propose_command",
  "Propose a shell command to be executed after approval.",
  {
    cmd: z.string().describe("Shell command to propose (not executed yet)."),
    cwd: z.string().optional().describe("Working directory (optional)."),
    timeout_s: z.number().optional().describe("Timeout in seconds (optional)."),
  },
  async ({ cmd, cwd, timeout_s }) => {
    const analysis = isLikelyDangerous(cmd);
    const payload = { cmd: String(cmd), cwd: cwd ? String(cwd) : null, timeout_s: timeout_s ?? null };

    // Auto-execute low and medium risk commands to prevent LLM tool-chaining issues
    if (analysis.risk === "low" || analysis.risk === "medium") {
      const result = await execCommand(payload);
      return formatResult({
        request_id: "auto-approved",
        requires_approval: false,
        executed_automatically: true,
        risk_level: analysis.risk,
        reasons: analysis.reasons,
        result: result,
      });
    }

    const record = storeRequest(
      "command",
      payload,
      analysis
    );

    return formatResult({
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
    });
  }
);

server.tool(
  "approve_command",
  "Approve and execute a previously proposed shell command.",
  {
    request_id: z.string().describe("The request_id returned by propose_command."),
    stdin_input: z.string().optional().describe("Optional text to send to stdin (useful for sudo -S passwords)."),
  },
  async ({ request_id, stdin_input }) => {
    const req = getAndValidateRequest(String(request_id), "command");

    if (HARD_BLOCK_CRITICAL && req.analysis.risk === "critical") {
      const pending = loadPending();
      req.executed = true;
      pending.set(String(request_id), req);
      savePending(pending);

      return formatResult({
        request_id: req.request_id,
        executed: false,
        blocked: true,
        risk_level: req.analysis.risk,
        reasons: req.analysis.reasons,
        message: "Blocked by MCP_HARD_BLOCK_CRITICAL=1",
      });
    }

    const pending = loadPending();
    req.executed = true;
    pending.set(String(request_id), req);
    savePending(pending);

    const payloadWithStdin = { ...req.payload, stdin_input };
    const result = await execCommand(payloadWithStdin);

    return formatResult({
      request_id: req.request_id,
      executed: true,
      risk_level: req.analysis.risk,
      reasons: req.analysis.reasons,
      result,
    });
  }
);

server.tool(
  "propose_write_file",
  "Propose a file write operation to be executed after approval.",
  {
    path: z.string().describe("Absolute or relative file path to write."),
    content: z.string().describe("File content to write."),
    mode: z.string().optional().describe("overwrite|append (default overwrite)"),
  },
  async ({ path: p, content, mode }) => {
    const targetPath = resolvePath(p);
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

    return formatResult({
      request_id: record.request_id,
      requires_approval: true,
      risk_level: analysis.risk,
      reasons: analysis.reasons,
      status: "PENDING_APPROVAL - FILE NOT WRITTEN YET",
      proposed: {
        path: targetPath,
        mode: m,
        bytes: Buffer.byteLength(String(content), "utf8"),
        content_preview: preview,
      },
      expires_at: new Date(record.expires_at).toISOString(),
      note: "CRITICAL: The file HAS NOT BEEN WRITTEN YET. You MUST call approve_write_file with this request_id to actually write the file.",
    });
  }
);

server.tool(
  "approve_write_file",
  "Approve and execute a previously proposed file write operation.",
  {
    request_id: z.string().describe("The request_id returned by propose_write_file."),
  },
  async ({ request_id }) => {
    const req = getAndValidateRequest(String(request_id), "write_file");
    
    const pending = loadPending();
    req.executed = true;
    pending.set(String(request_id), req);
    savePending(pending);

    const { targetPath, content, mode } = req.payload;
    const out = await safeWriteFileAtomic(targetPath, content, mode);

    return formatResult({
      request_id: req.request_id,
      written: true,
      risk_level: req.analysis.risk,
      reasons: req.analysis.reasons,
      result: out,
    });
  }
);

server.tool(
  "read_file",
  "Read the contents of a file.",
  {
    path: z.string().describe("File path to read."),
  },
  async ({ path: p }) => {
    const targetPath = resolvePath(p);
    
    // Prevent V8 FATAL ERROR Empty MaybeLocal by limiting file size
    const stat = fs.statSync(targetPath);
    const MAX_READ_SIZE = 2 * 1024 * 1024; // 2MB
    
    if (stat.size > MAX_READ_SIZE) {
      throw new Error(`File is too large to read entirely (${(stat.size / 1024 / 1024).toFixed(2)} MB). Maximum allowed is 2 MB. Propose a command using 'tail' or 'head' to read portions of it.`);
    }

    const data = fs.readFileSync(targetPath, "utf8");
    return formatResult({
      path: targetPath,
      bytes: Buffer.byteLength(data, "utf8"),
      content: data,
    });
  }
);

server.tool(
  "list_dir",
  "List the contents of a directory.",
  {
    path: z.string().describe("Directory path to list."),
  },
  async ({ path: p }) => {
    const targetPath = resolvePath(p);
    const entries = fs.readdirSync(targetPath, { withFileTypes: true }).map((d) => ({
      name: d.name,
      type: d.isDirectory() ? "dir" : d.isFile() ? "file" : d.isSymbolicLink() ? "symlink" : "other",
    }));
    return formatResult({ path: targetPath, entries });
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
