// harness/runtime.mjs — boots a Pi SDK session that loads the three
// resources of issue #13: the pi-security-analysis skill, the metrics
// extension, and the pi-subagents extension.

import {
  createAgentSessionRuntime as sdkCreateAgentSessionRuntime,
  createAgentSessionServices,
  createAgentSessionFromServices,
  getAgentDir,
  SessionManager,
} from "@earendil-works/pi-coding-agent";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);

// The harness boots headless (noExtensions:true), so no MCP-support extension is
// loaded. The litellm provider registers an MCP server at load time and throws
// "no loaded extension connects MCP servers" when it cannot. A scan only needs
// the model plus Pi's core tools, not litellm's MCP feature surface, so disable
// that registration here. Set before any session is created so the provider
// reads it while resolving its feature flags.
process.env.LITELLM_ENABLE_MCP = "0";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const metricsExtension = `${repoRoot}/extensions/pi-security-analysis.mjs`;
const piSubagentsExtension = require.resolve("pi-subagents");
// The model provider. noExtensions:true skips *discovered* extensions, which
// includes the globally-installed provider package (pi-provider-litellm), so a
// headless scan would otherwise fail with "No API key found for the selected
// model". Add it explicitly so the pinned skill/subagents stay hermetic while
// the session can still reach the configured model. Resolves from the user-scope
// install (no network); degrades to a skipped resource if it is not installed.
const modelProvider = "npm:pi-provider-litellm";

/**
 * Boot a session runtime with all three resources loaded.
 * Returns { runtime, services }; dispose with `await runtime.dispose()`.
 */
export async function createAgentSessionRuntime(options = {}) {
  const cwd = options.cwd ?? repoRoot;
  let services;
  const createRuntime = async ({ cwd, sessionManager, sessionStartEvent }) => {
    services = await createAgentSessionServices({
      cwd,
      resourceLoaderOptions: {
        // Hermetic boot: load ONLY the three resources this harness pins (the
        // skill, the metrics extension, and pi-subagents) from the explicit
        // paths below. Without noExtensions, Pi also discovers any globally
        // installed copies of pi-security-analysis and pi-subagents from the
        // agent dir, and their duplicate tool registrations (ask_user,
        // subagent_*) collide at extension-load time. noExtensions:true keeps
        // only the additionalExtensionPaths/additionalSkillPaths given here.
        noExtensions: true,
        additionalSkillPaths: [repoRoot],
        additionalExtensionPaths: [metricsExtension, piSubagentsExtension, modelProvider],
      },
    });
    return {
      ...(await createAgentSessionFromServices({
        services,
        sessionManager,
        sessionStartEvent,
      })),
      services,
      diagnostics: services.diagnostics,
    };
  };
  const runtime = await sdkCreateAgentSessionRuntime(createRuntime, {
    cwd,
    agentDir: getAgentDir(),
    sessionManager: options.sessionManager ?? SessionManager.inMemory(),
  });
  return { runtime, services };
}
