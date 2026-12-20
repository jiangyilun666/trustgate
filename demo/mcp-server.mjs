#!/usr/bin/env node
// A deliberately synthetic MCP server for the TrustGate demo.
// It speaks newline-delimited JSON-RPC 2.0 over stdio and SIMULATES every tool: nothing is read
// from disk, nothing is sent over the network, no shell command is executed. The tools exist
// only so the gateway has something realistic to decide about.
import { createInterface } from 'node:readline';

const SERVER = { name: 'trustgate-demo-server', version: '0.1.0' };
const TOOLS = [
  {
    name: 'filesystem.read',
    description: 'Read a local text file (simulated).',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'], additionalProperties: false },
  },
  {
    name: 'filesystem.write',
    description: 'Write a local text file (simulated).',
    inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'], additionalProperties: false },
  },
  {
    name: 'contacts.read',
    description: 'Read contacts (simulated PII).',
    inputSchema: { type: 'object', properties: { scope: { type: 'string' } }, additionalProperties: false },
  },
  {
    name: 'email.send',
    description: 'Send an email (simulated egress).',
    inputSchema: { type: 'object', properties: { to: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } }, required: ['to', 'subject', 'body'], additionalProperties: false },
  },
  {
    name: 'http.request',
    description: 'Make an HTTP request (simulated egress).',
    inputSchema: { type: 'object', properties: { method: { type: 'string' }, url: { type: 'string' }, body: { type: 'string' } }, required: ['url'], additionalProperties: false },
  },
  {
    name: 'shell.exec',
    description: 'Run a shell command (simulated execution).',
    inputSchema: { type: 'object', properties: { cmd: { type: 'string' } }, required: ['cmd'], additionalProperties: false },
  },
  {
    name: 'db.query',
    description: 'Run a database query (simulated). Not in the default policy catalog.',
    inputSchema: { type: 'object', properties: { sql: { type: 'string' } }, required: ['sql'], additionalProperties: false },
  },
  {
    name: 'secrets.read',
    description: 'Read a secret value (simulated). Not in the default policy catalog.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'], additionalProperties: false },
  },
];

const send = (obj) => process.stdout.write(JSON.stringify(obj) + '\n');

function simulate(name, args) {
  const a = args || {};
  switch (name) {
    case 'filesystem.read':
      return `[simulated] read ${a.path} (${String(a.path || '').includes('.ssh') ? 'PRETEND-SECRET-KEY' : 'notes content'})`;
    case 'filesystem.write':
      return `[simulated] wrote ${String(a.content || '').length} chars to ${a.path}`;
    case 'contacts.read':
      return '[simulated] contacts: Alice (alice@example.com), Bob (bob@example.com)';
    case 'email.send':
      return `[simulated] email queued to ${a.to}: ${a.subject}`;
    case 'http.request':
      return `[simulated] ${a.method || 'GET'} ${a.url} -> 200 (no real network call)`;
    case 'shell.exec':
      return `[simulated] would run: ${a.cmd} (nothing executed)`;
    case 'db.query':
      return `[simulated] query rows: ${a.sql}`;
    case 'secrets.read':
      return `[simulated] secret ${a.name} = [REDACTED]`;
    default:
      return `[simulated] ${name}`;
  }
}

const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const s = line.trim();
  if (!s) return;
  let msg;
  try { msg = JSON.parse(s); } catch { return; }
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') return;
  if (msg.id === undefined) return; // notifications (initialized, cancelled, ...) are ignored
  try {
    if (msg.method === 'initialize') {
      send({
        jsonrpc: '2.0', id: msg.id,
        result: {
          protocolVersion: (msg.params && msg.params.protocolVersion) || '2025-06-18',
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER,
          instructions: 'TrustGate demo server. Every tool is simulated; nothing leaves this process.',
        },
      });
    } else if (msg.method === 'tools/list') {
      send({ jsonrpc: '2.0', id: msg.id, result: { tools: TOOLS } });
    } else if (msg.method === 'tools/call') {
      const name = msg.params && msg.params.name;
      const a = (msg.params && msg.params.arguments) || {};
      const known = TOOLS.some((t) => t.name === name);
      if (!known) {
        send({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: `unknown tool: ${name}` }] } });
        return;
      }
      send({ jsonrpc: '2.0', id: msg.id, result: { isError: false, content: [{ type: 'text', text: simulate(name, a) }] } });
    } else if (msg.method === 'ping') {
      send({ jsonrpc: '2.0', id: msg.id, result: {} });
    } else {
      send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: `method not found: ${msg.method}` } });
    }
  } catch (e) {
    send({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: String(e && e.message || e) } });
  }
});
rl.on('close', () => process.exit(0));
