export * from './db';
export * from './server';

import { NexusRelayServer } from './server';

if (require.main === module) {
  const server = new NexusRelayServer();
  server.start().then(({ url, wsUrl }) => {
    console.log(`L3NZO-NEXUS Relay Server listening on ${url} (WS: ${wsUrl})`);
  });
}

