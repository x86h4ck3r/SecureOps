import { z } from 'zod';

export function createMcpOutputSchemas<const T extends readonly [string, ...string[]]>(domains: T) {
  const domain = z.enum(domains);
  return {
    domainListOutput: z.array(domain).length(domains.length),
    searchControlsOutput: z.array(z.object({
      id: z.string().min(1).max(32),
      domain,
      title: z.string().min(1).max(120),
      summary: z.string().min(1).max(500),
      guidance: z.string().min(1).max(1_000),
    }).strict()).max(5),
    incidentPlaybookOutput: z.object({
      title: z.string().min(1).max(120),
      severity: z.string().min(1).max(120),
      steps: z.array(z.string().min(1).max(500)).min(1).max(12),
    }).strict(),
  };
}

export const INCIDENT_SCENARIOS = ['phishing', 'compromised_endpoint', 'account_compromise'] as const;
export const incidentScenarioInput = z.string().max(128).describe(
  'One scenario value: phishing, compromised_endpoint or account_compromise.',
);
const incidentScenario = z.enum(INCIDENT_SCENARIOS);

export function parseIncidentScenario(value: unknown) {
  if (typeof value !== 'string') return incidentScenario.safeParse(value);

  const text = value.trim();
  const wrapped = text.match(/^\\?<value#[a-f0-9]{8}>\s*(phishing|compromised_endpoint|account_compromise)$/i);
  return incidentScenario.safeParse((wrapped?.[1] ?? text).toLowerCase());
}

export type SerializedMcpOutput =
  | { ok: true; text: string }
  | { ok: false; reason: 'invalid' | 'serialization' };

export function serializeMcpOutput<T>(value: unknown, schema: z.ZodType<T>): SerializedMcpOutput {
  const parsed = schema.safeParse(value);
  if (!parsed.success) return { ok: false, reason: 'invalid' };

  try {
    const text = JSON.stringify(parsed.data);
    return typeof text === 'string'
      ? { ok: true, text }
      : { ok: false, reason: 'serialization' };
  } catch {
    return { ok: false, reason: 'serialization' };
  }
}
