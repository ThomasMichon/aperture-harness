import { CONTROL_OPERATIONS, createGatewayControlClient } from './control-api.mjs';
import { createNdjsonLineParser } from './state-store.mjs';

const MCP_PROTOCOL_VERSION = '2025-03-26';
const MCP_SERVER_INFO = Object.freeze({
  name: 'aperture-gateway-control',
  version: '1.0.0',
});

const MCP_TOOL_TO_OP = new Map(CONTROL_OPERATIONS.filter(entry => entry.mcpName).map(entry => [entry.mcpName, entry]));

export function listControlMcpTools() {
  return [...MCP_TOOL_TO_OP.values()].map(entry => ({
    name: entry.mcpName,
    description: entry.description,
    inputSchema: entry.inputSchema,
  }));
}

/**
 * Thin JSON-RPC 2.0 MCP handler auto-generated from `CONTROL_OPERATIONS`.
 * Forwards every tool call to Aperture Gateway's `gateway-control/1` service with zero
 * duplicated business logic.
 */
export function createControlMcpHandler({ controlClient }) {
  if (!controlClient || typeof controlClient.call !== 'function') {
    throw new Error('createControlMcpHandler requires a controlClient');
  }

  return async function handleJsonRpc(msg) {
    if (!msg || typeof msg !== 'object') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request' } };
    }
    const hasId = Object.hasOwn(msg, 'id') && msg.id !== undefined;
    const id = hasId ? msg.id : null;
    const { method, params } = msg;
    const isNotification = !hasId;

    // JSON-RPC 2.0: notifications (absent `id`, distinct from explicit `id: null`) MUST NOT receive a response!
    if (isNotification || method === 'notifications/initialized') {
      return null;
    }
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: MCP_SERVER_INFO,
        },
      };
    }
    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }
    if (method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: { tools: listControlMcpTools() },
      };
    }
    if (method === 'tools/call') {
      const toolName = params?.name;
      const spec = MCP_TOOL_TO_OP.get(toolName);
      if (!spec) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ ok: false, code: 'unknown-tool', message: `Unknown MCP tool: ${String(toolName)}` }) }],
          },
        };
      }
      try {
        const result = await controlClient.call(spec.op, params?.arguments || {});
        // MCP structuredContent MUST always be a JSON object (never a bare array or primitive).
        const structuredContent = (result !== null && typeof result === 'object' && !Array.isArray(result))
          ? result
          : { items: result };
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
            structuredContent,
          },
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ ok: false, code: err.code || 'rpc-error', message: err.message }) }],
          },
        };
      }
    }

    if (isNotification) return null;
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${String(method)}` },
    };
  };
}

/**
 * Runs the thin schema-derived MCP server over newline-delimited JSON stdio, connected upstream
 * to Gateway's `gateway-control/1` authority over the user's local Gateway Connector pipe.
 */
export async function runControlMcpStdio({
  pipePath = null,
  connector = null,
  input = process.stdin,
  output = process.stdout,
} = {}) {
  const controlClient = createGatewayControlClient({ pipePath, connector });
  const handle = createControlMcpHandler({ controlClient });
  const inFlight = new Set();

  const parser = createNdjsonLineParser({
    maxLineBytes: 512 * 1024,
    onOversized() {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Message exceeds 512 KiB limit' } })}\n`);
    },
    onLine(lineBuf) {
      const text = lineBuf.toString('utf8').trim();
      if (!text) return;
      let parsed;
      try { parsed = JSON.parse(text); }
      catch {
        output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
        return;
      }
      const p = Promise.resolve(handle(parsed)).then(reply => {
        if (reply !== null && reply !== undefined) {
          output.write(`${JSON.stringify(reply)}\n`);
        }
      }).catch(err => {
        output.write(`${JSON.stringify({ jsonrpc: '2.0', id: parsed?.id ?? null, error: { code: -32603, message: err.message } })}\n`);
      }).finally(() => {
        inFlight.delete(p);
      });
      inFlight.add(p);
    },
  });

  await new Promise(resolveDone => {
    const finish = async () => {
      parser.halt();
      // Drain every in-flight MCP tool call before tearing down the upstream control client on stdin EOF!
      if (inFlight.size > 0) await Promise.allSettled([...inFlight]);
      controlClient.close();
      resolveDone();
    };
    input.on('data', chunk => parser.push(chunk));
    input.once('end', () => { finish(); });
    input.once('error', () => { finish(); });
  });
}
