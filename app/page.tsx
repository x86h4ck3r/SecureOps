import { Assistant } from './assistant';

const domains = [
  ['Identity & access', 'MFA, privileged access, account lifecycle'],
  ['Endpoint security', 'EDR, device isolation, malware triage'],
  ['Incident response', 'Preparation, detection, containment, recovery'],
  ['Data protection', 'Classification, handling, retention'],
];

export default function Home() {
  return (
    <main className="shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="SecureOps home">
          <span className="brand-mark">S</span>
          <span>SECUREOPS <small>KNOWLEDGE SYSTEM</small></span>
        </a>
        <span className="status"><i /> DEMO ENVIRONMENT</span>
      </header>

      <section className="hero">
        <div className="eyebrow">AI-ASSISTED SECURITY OPERATIONS</div>
        <h1>Find the right security<br /><em>answer. Faster.</em></h1>
        <p className="intro">
          Ask questions about security controls and incident response. The assistant retrieves
          approved reference material through MCP and answers using the AI account you connect.
        </p>
        <div className="hero-meta">
          <span><b>01</b> Visitor-controlled AI</span>
          <span><b>02</b> Read-only tools</span>
          <span><b>03</b> Guarded knowledge retrieval</span>
        </div>
      </section>

      <section className="workspace">
        <div className="panel assistant-panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">SECURITY KNOWLEDGE ASSISTANT</div>
              <h2>Ask SecureOps</h2>
            </div>
            <span className="live-tag">MCP CONNECTED BY REQUEST</span>
          </div>
          <Assistant />
          <p className="disclaimer">
            Demonstration only. Content is illustrative and is not an approved corporate policy
            or a substitute for incident command, legal advice, or your organisation's procedures.
          </p>
        </div>

        <aside className="side-panel">
          <div className="eyebrow">KNOWLEDGE DOMAINS</div>
          <h3>What it can help with</h3>
          <ul className="domain-list">
            {domains.map(([name, desc], index) => (
              <li key={name}>
                <span className="domain-number">0{index + 1}</span>
                <span><b>{name}</b><small>{desc}</small></span>
              </li>
            ))}
          </ul>
          <div className="security-note">
            <div className="eyebrow">SECURITY DESIGN</div>
            <p>Only explicitly registered read-only tools are exposed. The MCP route validates
              requests, applies a basic rate limit and checks tool output before returning it.</p>
          </div>
        </aside>
      </section>

      <footer>
        <span>SECUREOPS / TENSORPASS AI CONNECT DEMO</span>
        <span>Built for technical evaluation · No production data</span>
      </footer>
    </main>
  );
}
