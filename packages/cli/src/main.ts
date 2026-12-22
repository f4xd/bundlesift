import { TOOL_NAME, TOOL_VERSION } from "@repo/core";
import { helpText, parseArguments } from "./args.ts";
import { analyzeCommand, diffCommand, ScopeFileError, type Environment } from "./commands.ts";
import { EXIT, UsageError } from "./meta.ts";
import { visible } from "./terminal.ts";

/**
 * Runs the command line tool and returns its exit code. It never calls
 * process.exit and reads nothing from the process directly, so it can be run
 * inside a test.
 */
export async function main(argv: readonly string[], given: Environment): Promise<number> {
  // Messages quote file names, addresses and pieces of what was read. None of it reaches a terminal as a
  // character the terminal would act on.
  const environment: Environment = { ...given, stderr: (text) => given.stderr(visible(text)) };
  try {
    const args = parseArguments(argv);
    switch (args.command) {
      case "help":
        environment.stdout(helpText());
        return EXIT.ok;
      case "version":
        environment.stdout(`${TOOL_VERSION}\n`);
        return EXIT.ok;
      case "diff":
        return await diffCommand(args, environment);
      case "analyze":
        return await analyzeCommand(args, environment);
    }
  } catch (error) {
    if (error instanceof UsageError) {
      environment.stderr(`${TOOL_NAME}: ${error.message}\n`);
      return EXIT.usage;
    }
    if (error instanceof ScopeFileError) {
      environment.stderr(`${TOOL_NAME}: ${error.message}\n`);
      return EXIT.scope;
    }
    environment.stderr(
      `${TOOL_NAME}: unexpected error: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`,
    );
    return EXIT.error;
  }
}
