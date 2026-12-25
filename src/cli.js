#!/usr/bin/env node

const fs = require('fs');
const path = require('path');
const minimist = require('minimist');
const MCPSecurityLinter = require('./index');
const { formatOutput } = require('./formatters');
const { printable } = require('./formatters/console');
const packageJson = require('../package.json');

const DEFAULT_CONFIG_FILE = '.mcp-lint.json';
const VALID_FORMATS = ['console', 'json', 'sarif'];

// Exit codes: 0 = no findings, 1 = findings reported, 2 = the linter could
// not run (bad option, unreadable configuration, missing path, ...).
const EXIT_FINDINGS = 1;
const EXIT_ERROR = 2;

const HELP = `
MCP Security Linter v${packageJson.version}

Usage: mcp-lint [path] [options]

Options:
  -c, --config   Configuration file path (default: .mcp-lint.json)
  -f, --format   Output format: console, json, sarif (default: console)
  -o, --output   Output file path
  -v, --version  Show the version number
  -h, --help     Show this help message

Exit codes:
  0  No security issues found
  1  Security issues found
  2  The linter could not run (invalid option, configuration or path)

Examples:
  mcp-lint .
  mcp-lint src/ --format sarif --output results.sarif
  mcp-lint --config custom-config.json
`;

class UsageError extends Error {}

function parseArguments(args) {
  return minimist(args, {
    string: ['config', 'format', 'output'],
    boolean: ['help', 'version'],
    alias: {
      c: 'config',
      f: 'format',
      o: 'output',
      h: 'help',
      v: 'version'
    },
    default: {
      format: 'console'
    }
  });
}

function lastValue(value) {
  return Array.isArray(value) ? value[value.length - 1] : value;
}

/**
 * Load the configuration. A file named with --config must exist; the
 * default .mcp-lint.json is optional and is looked up in the current
 * directory first, then in the directory being scanned.
 */
function loadConfig(explicitPath, targetPath) {
  let configPath = null;

  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) {
      throw new UsageError(`Configuration file not found: ${explicitPath}`);
    }
    configPath = explicitPath;
  } else {
    const candidates = [DEFAULT_CONFIG_FILE];
    try {
      if (fs.statSync(targetPath).isDirectory()) {
        candidates.push(path.join(targetPath, DEFAULT_CONFIG_FILE));
      }
    } catch (error) {
      // a missing target path is reported by the caller
    }
    configPath = candidates.find(candidate => fs.existsSync(candidate)) || null;
  }

  if (!configPath) return {};

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } catch (error) {
    throw new UsageError(`Could not read configuration file ${configPath}: ${error.message}`);
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new UsageError(`Configuration file ${configPath} must contain a JSON object`);
  }

  return parsed;
}

function reportSkippedFiles(skipped) {
  if (!skipped || skipped.length === 0) return;

  console.error(`Warning: ${skipped.length} file(s) were not analyzed:`);
  skipped.slice(0, 20).forEach(entry => {
    console.error(`  ${printable(entry.file)} (${entry.reason})`);
  });
  if (skipped.length > 20) {
    console.error(`  ... and ${skipped.length - 20} more`);
  }
}

async function main() {
  const argv = parseArguments(process.argv.slice(2));

  if (argv.help) {
    console.log(HELP);
    return 0;
  }

  if (argv.version) {
    console.log(packageJson.version);
    return 0;
  }

  const format = lastValue(argv.format);
  if (!VALID_FORMATS.includes(format)) {
    throw new UsageError(`Unsupported output format '${format}'. Expected one of: ${VALID_FORMATS.join(', ')}.`);
  }

  const targetPath = argv._.length > 0 ? String(argv._[0]) : '.';
  if (!fs.existsSync(targetPath)) {
    throw new UsageError(`Path not found: ${targetPath}`);
  }

  const outputPath = lastValue(argv.output);
  const config = loadConfig(lastValue(argv.config), targetPath);

  const linter = new MCPSecurityLinter(config);
  const findings = await linter.analyze(targetPath);

  const output = formatOutput(findings, format);

  if (outputPath) {
    try {
      fs.writeFileSync(outputPath, output);
    } catch (error) {
      throw new UsageError(`Could not write results to ${outputPath}: ${error.message}`);
    }
    console.log(`Results written to ${outputPath}`);
  } else {
    console.log(output);
  }

  reportSkippedFiles(linter.skippedFiles);

  if (findings.length > 0) {
    if (format === 'console') {
      console.log(`\nFound ${findings.length} security issue(s)`);
    }
    return EXIT_FINDINGS;
  }

  return 0;
}

main().then(code => {
  process.exitCode = code;
}).catch(error => {
  if (error instanceof UsageError) {
    console.error(`Error: ${error.message}`);
  } else {
    console.error('Error:', error);
  }
  process.exitCode = EXIT_ERROR;
});
