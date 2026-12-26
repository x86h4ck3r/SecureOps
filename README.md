# SecureOps Knowledge Assistant

A portfolio demonstration of **TensorPass AI Connect + MCP** for a security operations use case.

## Live demo

**Try SecureOps:** https://secure-ops-assistant.vercel.app

The hosted demo uses illustrative security knowledge and read-only MCP tools. It is intended for evaluation and demonstration, not operational security incident handling.

The site gives visitors an AI assistant for approved, illustrative security-control and incident-response reference material. The visitor connects their own AI account through AI Wallet; the website exposes a small set of read-only MCP tools.

> This is a demonstration, not an operational SOC platform. The knowledge base is fictional/illustrative. Do not add real incident data, credentials, customer information or internal company policies.

## Screenshots

### Desktop assistant

![Desktop SecureOps assistant interface with the chat panel open](docs/screenshots/Full-Assistant-Desktop-View.png)

### Mobile assistant

![Mobile SecureOps assistant interface showing suggested questions and the chat input](docs/screenshots/SecureOps-Assistant-MobileView.jpeg)

### MCP tool activity and response

![Mobile MCP tool activity showing an approved control search and its assistant response](docs/screenshots/SecureOps-Assistant-MCP-MobileView.jpeg)

## Why this project

This project demonstrates a Solutions Engineer workflow:

- Integrating the AI Connect React components into a Next.js application.
- Exposing application knowledge through a stateless MCP endpoint.
- Designing bounded, read-only tools with clear schemas and descriptions.
- Applying server-side request limits, same-origin browser checks and output checks.
- Explaining the architecture, security trade-offs and deployment requirements.

## Requirements

- Node.js 26 or later.
- npm.
- A browser supported by AI Wallet, with an AI provider account connected.
- A TensorPass site key for the domain (optional for local exploration; recommended for the full experience).

## Run locally

```bash
npm install
cp .env.example .env.local
npm run dev
```

Open http://localhost:3000.

For a full TensorPass site-key setup, sign in to TensorPass and create a key for your domain:

```bash
npx @tensorpass/aiconnect site-key your-public-domain.example
```

Use the public domain for the site when creating the key. The resulting key also works on
`localhost` during development.

Put the generated value in `.env.local`:

```dotenv
NEXT_PUBLIC_TENSORPASS_SITE_KEY=tpk_your_generated_key
```

Restart the development server after changing the environment file. The site key is public by design and is intended for the browser. **Never put provider API keys, passwords or other secrets in `NEXT_PUBLIC_*` variables.**

Install AI Wallet in a supported browser, connect an AI account, reload the page and ask a question. Without a site key, the app may still be explored through the available wallet/provider sign-in path, but TensorPass site-key features will not be enabled.

## Example questions

- What should I do first after detecting a suspected phishing email?
- Explain the minimum steps for containing a compromised endpoint.
- What controls reduce the risk of privileged account compromise?
- Which security domains are covered by this knowledge base?

The assistant should retrieve relevant material through MCP tools before answering. If the knowledge base has no matching material, it should say so rather than invent a policy.

## Architecture

```mermaid
flowchart TD
    A["Visitor's browser"] --> B["Next.js assistant UI<br/>TensorPass AI Connect React"]
    B <--> C["AI Wallet / visitor's chosen AI provider"]
    C -->|"Model requests a tool"| D["MCP endpoint<br/>POST /api/mcp"]
    D --> E["Request protections<br/>Origin check · 16 KiB body cap<br/>In-memory per-address rate limit"]
    E --> F["Read-only MCP tool registry<br/>Zod input validation"]
    F --> G["Illustrative security knowledge base<br/>4 domains · 5 controls · 3 playbooks"]
    G --> H["Zod output validation<br/>TensorPass result check"]
    H -->|"Validated tool result"| C
    C -->|"Grounded response"| B
```

The diagram shows the request and response path. The assistant uses the visitor's connected AI
provider; the application serves the MCP tools and illustrative knowledge base. The request
protections and validation are enforced by the server route, while assistant instructions guide
model behaviour but are not a server-enforced security boundary.

### MCP tools

| Tool | Purpose |
|---|---|
| `list_security_domains` | Lists the domains available in the demo |
| `search_security_controls` | Searches a small, approved set of illustrative controls |
| `get_incident_playbook` | Retrieves a read-only checklist for a selected incident scenario |

No write, administrative, account, endpoint-control or remediation tool is exposed.

## Knowledge base

The complete illustrative dataset is maintained in `lib/knowledge.ts`. It contains four
domains, five controls and three incident-response playbooks. It does not contain a real
organisation's mandatory policies, contacts, infrastructure or incident records.

### Domains and controls

| ID | Domain | Control | Tags | Summary |
|---|---|---|---|---|
| `IAM-001` | `identity-and-access` | Multi-factor authentication | `mfa`, `authentication`, `identity`, `privileged access` | Require MFA for remote access, privileged accounts and sensitive business systems. |
| `IAM-002` | `identity-and-access` | Privileged access management | `admin`, `privileged`, `least privilege`, `access` | Separate admin identities and grant elevated access only when needed. |
| `END-001` | `endpoint-security` | Endpoint detection and response | `edr`, `endpoint`, `malware`, `isolation` | Maintain endpoint telemetry and an approved process for investigating and isolating suspicious devices. |
| `IR-001` | `incident-response` | Incident reporting and triage | `incident`, `report`, `triage`, `severity` | Provide a route to report suspected events and assign severity. |
| `DP-001` | `data-protection` | Data minimisation | `privacy`, `data`, `classification`, `retention` | Collect and disclose only information needed for a defined business purpose. |

The control objects also hold guidance text. That guidance covers phishing-resistant MFA and
exception review; separate named admin accounts and regular membership reviews; endpoint
telemetry, isolation and authorisation; incident reporting and evidence preservation; and data
classification, access limits and retention. These are illustrative recommendations, not
formal organisational requirements.

### Incident-response playbooks

| Scenario | Playbook | Current checklist focus |
|---|---|---|
| `phishing` | Suspected phishing email | Avoid interacting with the message, report it through the approved channel, preserve it where allowed, and escalate exposed credentials to authorised responders. |
| `compromised_endpoint` | Suspected compromised endpoint | Notify incident response, preserve telemetry, avoid destructive changes without direction, assess isolation, and document decisions. |
| `account_compromise` | Suspected account compromise | Report the account and service, avoid sharing secrets, have an authorised admin assess sessions and credentials, review activity, and document recovery. |

Each playbook is stored in `PLAYBOOKS` with a title, severity description and ordered `steps`.
Each control is stored in `CONTROLS` with an ID, domain, title, summary, guidance and tags.
`DOMAINS` is the accepted domain list used by both the dataset and MCP input validation.

### Search and MCP mapping

`list_security_domains` returns `DOMAINS`. `search_security_controls` searches `CONTROLS`,
applies the optional domain filter and returns at most five records. `get_incident_playbook`
accepts one of the three scenario keys and returns the matching `PLAYBOOKS` entry. The route in
`app/api/mcp/route.ts` validates each tool's arguments and applies the contracts from
`lib/mcp-contracts.ts`; results are checked with TensorPass's server-side result guard before
being returned.

Search is case-insensitive. Exact control ID and title matches rank first, matching tags get
extra weight, and common English stop words are ignored. A blank query returns the first five
controls in dataset order. A query with only stop words or no matching terms returns an empty
array. Ties preserve dataset order, so repeated searches are deterministic.

### Adding approved demo content

To add a control, add one object to `CONTROLS` with a unique ID, one existing `Domain`, a title,
summary, general guidance and relevant tags. Keep its output fields within the Zod bounds in
`lib/mcp-contracts.ts`. Do not add real credentials, private incident data or unsupported claims
that the guidance is mandatory.

To add a playbook, add a new key to `PLAYBOOKS` with a title, severity description and ordered
steps. Then add that key to the `scenario` enum in `app/api/mcp/route.ts` and keep the output
within the playbook schema in `lib/mcp-contracts.ts`. Update the table above and add a search or
MCP validation test. New
content should remain clearly illustrative unless the project owner approves a different source
and authority for it.

## Tool activity display

`toolLabels` gives the TensorPass component a friendly label for each tool activity row. The
component displays the label and a summary of the tool arguments in that row, separately from
the assistant's answer. The completion word is an accessibility announcement styled as visually
hidden by the imported TensorPass stylesheet. For example, a text extraction may concatenate
`Retrieving incident response playbook`, `scenario phishing` and `done`; those strings are not
MCP result content or part of the final answer. If `done` is visibly rendered in the browser,
check that `@tensorpass/aiconnect-react/styles.css` loaded before treating it as an SDK defect.

## Security considerations and limitations

- **Public demo content:** The data is intentionally non-sensitive. The endpoint does not authenticate visitors because it only returns public demo material.
- **Read-only by design:** Every tool is annotated read-only. There are no actions that change accounts, devices or business records.
- **Input bounds:** Zod schemas cap input size and constrain incident scenarios to an enum.
- **Request limits:** The route caps request bodies and applies a simple in-memory per-address limit. The counter is local to one process and is not globally consistent across serverless instances or restarts. Use a shared store for multi-instance production deployments.
- **Proxy trust:** `MCP_TRUSTED_IP_HEADER` explicitly selects `x-real-ip` or `cf-connecting-ip`. Configure it only when a trusted hosting proxy overwrites that header. The route validates that the value is one IP address and does not read `X-Forwarded-For`. If no trusted header is configured or available, requests share the `unknown` bucket.
- **Origin check:** Browser requests carrying an `Origin` header must match the site's origin. Requests from non-browser MCP clients may omit it.
- **Output checking:** Every tool result is first validated against an explicit Zod output schema, then checked with TensorPass's `checkToolResult` guard before it is serialized and returned. Server-only deny patterns are kept out of the browser chat policy. Serialization failures return a generic tool error.
- **Assistant behaviour:** Instructions and browser-side TensorPass guards ask the model to ground answers in retrieved material, avoid soliciting sensitive information and refuse system changes. They influence model behaviour; they are not a server-enforced guarantee. The server enforces bounded MCP inputs, output schemas, read-only tool registration and public demo data only.
- **Content Security Policy:** No CSP is set yet. The page imports TensorPass's stylesheet and currently loads Google Fonts, while AI Wallet behavior also needs to be tested in supported browsers. The official integration documentation does not provide a complete CSP allowlist for this combination, so a restrictive policy needs deployment-specific verification first.
- **No secret handling:** Do not add credentials, API keys, production logs or personal information to this demo.
- **No production assurance:** The sample has not been penetration-tested or independently security-reviewed. Before production use, add automated tests, observability, shared rate limiting, deployment-specific proxy validation and a formal threat model.

## Build and deploy

Run the local unit tests with `npm test`. They use Node's built-in test runner and cover search
ranking, domain filters, stop-word and empty queries, MCP output schemas and serialization
failure, plus the SDK injection guard. They do not simulate a model answer: sensitive-information
and infrastructure-change refusals come from assistant instructions and cannot be certified by
these deterministic tests.

```bash
npm test
npm run build
npm start
```

Deploy as a Next.js application on a compatible host such as Vercel. Configure `NEXT_PUBLIC_TENSORPASS_SITE_KEY` in the hosting environment and rebuild after adding it. Configure `MCP_TRUSTED_IP_HEADER` only after confirming that the hosting proxy supplies and overwrites the selected supported header. For production, replace the in-memory rate limiter with a shared store.

## Repository hygiene

- Keep `.env.local` out of Git.
- Commit `.env.example`, never real keys.
- Do not add real company policies or customer data.
- Document any changes to tool permissions and security boundaries.
- Keep the AI Connect SDK and MCP dependencies updated.

## AI assistance disclosure

GPT-6 assisted with the initial project scaffold and documentation. The project author must review, run, test and understand every line before publishing or presenting it.
