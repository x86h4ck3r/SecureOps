'use client';

import { useState } from 'react';
import { AiConnect } from '@tensorpass/aiconnect';
import { AiChatPanel, AiConnectProvider } from '@tensorpass/aiconnect-react';
import '@tensorpass/aiconnect-react/styles.css';
import { chatPolicy } from '../lib/policy';

function createClient() {
  return new AiConnect({
    siteKey: process.env.NEXT_PUBLIC_TENSORPASS_SITE_KEY,
  });
}

export function Assistant() {
  const [client] = useState(createClient);

  return (
    <AiConnectProvider client={client} locale="en">
      <AiChatPanel
        mcp="/api/mcp"
        system={chatPolicy.instructions}
        guards={chatPolicy}
        title="SecureOps assistant"
        suggestions={chatPolicy.sampleQuestions}
        toolLabels={{
          search_security_controls: 'Searching approved controls',
          get_incident_playbook: 'Retrieving incident response playbook',
          list_security_domains: 'Checking available knowledge domains',
        }}
        credit
      />
    </AiConnectProvider>
  );
}
