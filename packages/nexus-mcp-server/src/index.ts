#!/usr/bin/env node
export * from './client';
export * from './server';

import { startStdioMcpServer } from './server';

if (require.main === module) {
  startStdioMcpServer().catch((err) => {
    console.error('L3NZO-NEXUS MCP Server fatal error:', err);
    process.exit(1);
  });
}

