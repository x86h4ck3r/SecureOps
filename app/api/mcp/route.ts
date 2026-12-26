import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { checkToolResult } from '@tensorpass/aiconnect/guards';
import { isIP } from 'node:net';
import { z } from 'zod';
import { serverToolResultPolicy } from '../../../lib/server-policy';
import {
  createMcpOutputSchemas,
  incidentScenarioInput,
  parseIncidentScenario,
  serializeMcpOutput,
} from '../../../lib/mcp-contracts';
import { CONTROLS, DOMAINS, PLAYBOOKS, searchControls } from '../../../lib/knowledge';

const MAX_BODY_BYTES = 16_384;
const ALLOWED_BROWSER_ORIGIN = 'https://www.obsidiansecurityltd.com';
const ALLOWED_CORS_HEADERS = 'Content-Type, Accept, MCP-Protocol-Version, MCP-Method, MCP-Name';
const ALLOWED_CORS_HEADER_NAMES = new Set([
  'content-type',
  'accept',
  'mcp-protocol-version',
  'mcp-method',
  'mcp-name',
]);
const READ_ONLY = { readOnlyHint: true, openWorldHint: false } as const;
const WINDOW_MS = 60_000;
const REQUEST_LIMIT = 40;
const requests = new Map<string, { count: number; resetAt: number }>();
const TRUSTED_IP_HEADERS = new Set(['x-real-ip', 'cf-connecting-ip']);
const { domainListOutput, searchControlsOutput, incidentPlaybookOutput } = createMcpOutputSchemas(DOMAINS);

function visitorAddress(headers: Headers) {
  const configured = process.env.MCP_TRUSTED_IP_HEADER?.trim().toLowerCase();
  if (!configured || !TRUSTED_IP_HEADERS.has(configured)) return 'unknown';

  // Only read a single IP from an explicitly configured, supported proxy header.
  // The proxy must overwrite client input for that header before forwarding requests.
  const value = headers.get(configured)?.trim();
  return value && isIP(value) ? value : 'unknown';
}

function rateLimit(address: string) {
  const now = Date.now();
  // Bound stale entries in this demo's process-local map.
  if (requests.size > 10_000) {
    for (const [key, value] of requests) {
      if (value.resetAt <= now) requests.delete(key);
    }
  }
  const current = requests.get(address);
  if (!current || current.resetAt <= now) {
    requests.set(address, { count: 1, resetAt: now + WINDOW_MS });
    return { allowed: true, retryAfter: 0 };
  }
  current.count += 1;
  if (current.count <= REQUEST_LIMIT) return { allowed: true, retryAfter: 0 };
  return { allowed: false, retryAfter: Math.max(1, Math.ceil((current.resetAt - now) / 1000)) };
}

function textResult(value: string, isError = false) {
  return { content: [{ type: 'text' as const, text: value }], isError };
}

function checkedResult<T>(value: unknown, outputSchema: z.ZodType<T>) {
  const serialized = serializeMcpOutput(value, outputSchema);
  if (!serialized.ok) {
    return serialized.reason === 'serialization'
      ? textResult('This result could not be safely serialized.', true)
      : textResult('This result is not available in the demonstration knowledge base.', true);
  }

  return checkToolResult(serialized.text, serverToolResultPolicy).ok
    ? textResult(serialized.text)
    : textResult('This result is not available in the demonstration knowledge base.', true);
}

function withAllowedOrigin(response: Response, origin: string | null) {
  if (origin !== ALLOWED_BROWSER_ORIGIN) return response;

  const headers = new Headers(response.headers);
  headers.set('Access-Control-Allow-Origin', ALLOWED_BROWSER_ORIGIN);
  headers.append('Vary', 'Origin');
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function createServer() {
  const server = new McpServer({ name: 'secureops-knowledge', version: '1.0.0' });

  server.registerTool('list_security_domains', {
    title: 'List security knowledge domains',
    description: 'List the security knowledge domains available in this demonstration. Call this when the visitor asks what topics are covered.',
    inputSchema: {},
    annotations: READ_ONLY,
  }, async () => checkedResult(DOMAINS, domainListOutput));

  server.registerTool('search_security_controls', {
    title: 'Search security controls',
    description: 'Search the approved demonstration controls by words and optionally by domain. Send only terms the visitor mentioned. Returns at most five matching controls. If no results are returned, explain that the knowledge base has no matching entry.',
    inputSchema: {
      query: z.string().trim().max(120).default('').describe('Short search phrase, up to 120 characters.'),
      domain: z.enum(DOMAINS).optional().describe('Optional domain filter. Leave out unless the visitor names a domain.'),
    },
    annotations: READ_ONLY,
  }, async ({ query, domain }) => checkedResult(searchControls(query, domain), searchControlsOutput));

  server.registerTool('get_incident_playbook', {
    title: 'Get incident response playbook',
    description: 'Retrieve a demonstration response checklist for a suspected phishing email, compromised endpoint or compromised account. Set scenario to exactly one literal value: phishing, compromised_endpoint or account_compromise. Send only that value, with no markup or extra text. This is general guidance, not a replacement for the organisation incident commander.',
    inputSchema: {
      scenario: incidentScenarioInput,
    },
    annotations: READ_ONLY,
  }, async ({ scenario }) => {
    const parsedScenario = parseIncidentScenario(scenario);
    if (!parsedScenario.success) {
      return textResult('Unsupported incident scenario. Use phishing, compromised_endpoint or account_compromise.', true);
    }
    return checkedResult(PLAYBOOKS[parsedScenario.data], incidentPlaybookOutput);
  });

  return server;
}

export async function POST(request: Request) {
  const origin = request.headers.get('origin');
  const requestOrigin = new URL(request.url).origin;

  // Browser requests must be same-origin or from the one explicitly authorised Obsidian website.
  // Requests from non-browser MCP clients may omit Origin.
  if (origin && origin !== requestOrigin && origin !== ALLOWED_BROWSER_ORIGIN) {
    return Response.json({ error: 'Cross-origin requests are not allowed.' }, { status: 403 });
  }

  const limit = rateLimit(visitorAddress(request.headers));
  if (!limit.allowed) {
    return withAllowedOrigin(Response.json(
      { error: 'Too many requests. Try again shortly.' },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfter) } },
    ), origin);
  }

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    maxRequestBodySize: MAX_BODY_BYTES,
  });
  await createServer().connect(transport);
  return withAllowedOrigin(await transport.handleRequest(request), origin);
}

export async function OPTIONS(request: Request) {
  const origin = request.headers.get('origin');
  const method = request.headers.get('access-control-request-method')?.toUpperCase();
  const requestedHeaders = (request.headers.get('access-control-request-headers') ?? '')
    .split(',')
    .map((header) => header.trim().toLowerCase())
    .filter(Boolean);

  if (
    origin !== ALLOWED_BROWSER_ORIGIN ||
    method !== 'POST' ||
    requestedHeaders.some((header) => !ALLOWED_CORS_HEADER_NAMES.has(header))
  ) {
    return new Response(null, { status: 403 });
  }

  return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': ALLOWED_BROWSER_ORIGIN,
      'Access-Control-Allow-Methods': 'POST',
      'Access-Control-Allow-Headers': ALLOWED_CORS_HEADERS,
      'Access-Control-Max-Age': '600',
      Vary: 'Origin',
    },
  });
}

function methodNotAllowed(request: Request) {
  const response = Response.json({ error: 'Method not allowed' }, { status: 405, headers: { Allow: 'POST' } });
  return withAllowedOrigin(response, request.headers.get('origin'));
}

export function GET(request: Request) {
  return methodNotAllowed(request);
}

export function DELETE(request: Request) {
  return methodNotAllowed(request);
}
