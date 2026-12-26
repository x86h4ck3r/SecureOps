export const DOMAINS = [
  'identity-and-access',
  'endpoint-security',
  'incident-response',
  'data-protection',
] as const;

export type Domain = typeof DOMAINS[number];

const STOP_WORDS = new Set([
  'a', 'about', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from', 'how', 'i',
  'in', 'is', 'it', 'of', 'on', 'or', 'our', 'the', 'to', 'what', 'when', 'which', 'with',
]);

function searchTerms(query: string) {
  return query.toLowerCase().match(/[\p{L}\p{N}-]+/gu)?.filter((term) => !STOP_WORDS.has(term)) ?? [];
}

export const CONTROLS = [
  {
    id: 'IAM-001',
    domain: 'identity-and-access',
    title: 'Multi-factor authentication',
    summary: 'Require MFA for remote access, privileged accounts and access to sensitive business systems.',
    guidance: 'Prefer phishing-resistant authentication where supported. Review exceptions, monitor enrolment and remove factors when accounts are deprovisioned.',
    tags: ['mfa', 'authentication', 'identity', 'privileged access'],
  },
  {
    id: 'IAM-002',
    domain: 'identity-and-access',
    title: 'Privileged access management',
    summary: 'Separate administrative identities from everyday user identities and grant elevated access only when needed.',
    guidance: 'Use named administrator accounts, time-bound elevation where available, strong authentication and auditable approval. Review privileged group membership regularly.',
    tags: ['admin', 'privileged', 'least privilege', 'access'],
  },
  {
    id: 'END-001',
    domain: 'endpoint-security',
    title: 'Endpoint detection and response',
    summary: 'Maintain endpoint telemetry and an approved process for investigating and isolating suspicious devices.',
    guidance: 'Confirm the device identity, preserve relevant telemetry, assess business impact and use the organisation-approved isolation workflow. Record who authorised containment.',
    tags: ['edr', 'endpoint', 'malware', 'isolation'],
  },
  {
    id: 'IR-001',
    domain: 'incident-response',
    title: 'Incident reporting and triage',
    summary: 'Provide a clear route for reporting suspected security events and assigning an incident severity.',
    guidance: 'Capture the reporter, time observed, affected service, indicators and business impact. Avoid destructive remediation before evidence preservation and incident-lead direction.',
    tags: ['incident', 'report', 'triage', 'severity'],
  },
  {
    id: 'DP-001',
    domain: 'data-protection',
    title: 'Data minimisation',
    summary: 'Collect and disclose only the information required for a defined business purpose.',
    guidance: 'Classify information, limit access to approved roles, avoid copying sensitive data into public AI tools and follow retention and disposal requirements.',
    tags: ['privacy', 'data', 'classification', 'retention'],
  },
] as const;

export const PLAYBOOKS = {
  phishing: {
    title: 'Suspected phishing email',
    severity: 'Assess and escalate',
    steps: [
      'Do not click links, open attachments or reply to the message.',
      'Report the message using the organisation-approved reporting channel.',
      'Preserve the original message and relevant headers when the process allows.',
      'If credentials were entered, contact the authorised security team immediately so they can assess session revocation and credential reset.',
      'The security team should scope recipients, inspect indicators and document containment and recovery decisions.',
    ],
  },
  compromised_endpoint: {
    title: 'Suspected compromised endpoint',
    severity: 'Potential security incident',
    steps: [
      'Notify the authorised incident-response contact and record the device identifier and time observed.',
      'Do not power off, wipe or reimage the device unless the incident lead directs it.',
      'Preserve available EDR alerts, timestamps and relevant logs.',
      'An authorised responder should assess containment, including network isolation where appropriate.',
      'Document actions, approvals, evidence handling and recovery validation.',
    ],
  },
  account_compromise: {
    title: 'Suspected account compromise',
    severity: 'Potential identity incident',
    steps: [
      'Report the suspected account and affected service through the approved incident channel.',
      'Record the time, suspicious activity and any known affected sessions without sharing passwords or authentication codes.',
      'An authorised identity or security administrator should assess session revocation, credential reset and MFA integrity.',
      'Review sign-in activity, privilege changes, forwarding rules and related access.',
      'Document scope, containment, recovery and follow-up control improvements.',
    ],
  },
} as const;

export type Scenario = keyof typeof PLAYBOOKS;

export function searchControls(query: string, domain?: Domain) {
  const normalizedQuery = query.trim().toLowerCase();
  const terms = searchTerms(query);
  return CONTROLS
    .filter((control) => !domain || control.domain === domain)
    .map((control, index) => {
      const id = control.id.toLowerCase();
      const title = control.title.toLowerCase();
      const tags = control.tags.map((tag) => tag.toLowerCase());
      const titleTerms = searchTerms(title);
      const domainTerms = searchTerms(control.domain);
      let score = tags.includes(normalizedQuery) ? 20 : 0;

      if (normalizedQuery && normalizedQuery === id) score += 1_000;
      if (normalizedQuery && normalizedQuery === title) score += 800;

      for (const term of terms) {
        if (id === term) score += 100;
        if (titleTerms.includes(term)) score += 24;
        if (domainTerms.includes(term)) score += 10;
        if (tags.some((tag) => searchTerms(tag).includes(term))) score += 12;
        if (control.summary.toLowerCase().includes(term)) score += 4;
        if (control.guidance.toLowerCase().includes(term)) score += 2;
      }

      return { control, score, index };
    })
    .filter(({ score }) => terms.length === 0 ? normalizedQuery.length === 0 : score > 0)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, 5)
    .map(({ control }) => ({
      id: control.id,
      domain: control.domain,
      title: control.title,
      summary: control.summary,
      guidance: control.guidance,
    }));
}
