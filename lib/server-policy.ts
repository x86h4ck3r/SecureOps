import 'server-only';

import type { GuardPolicy } from '@tensorpass/aiconnect/guards';

// Keep names that should never appear in a result on the server. This demo's
// knowledge base is public and contains no real internal identifiers.
export const serverToolResultPolicy: GuardPolicy = {
  denyPatterns: ['internal_admin_notes', 'credential_store', 'production_secrets'],
};
