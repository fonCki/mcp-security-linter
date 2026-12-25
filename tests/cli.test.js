const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const cliPath = path.join(__dirname, '..', 'src', 'cli.js');

describe('CLI', () => {
  let tempDir;
  let vulnerableFile;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-cli-'));
    vulnerableFile = path.join(tempDir, 'vulnerable.js');
    fs.writeFileSync(
      vulnerableFile,
      "const { exec } = require('child_process'); const cmd = process.env.CMD; exec(cmd);"
    );
  });

  afterEach(() => {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test('exits with failure for console findings', () => {
    const result = runCli([vulnerableFile, '--format', 'console']);

    expect(result.status).toBe(1);
    expect(result.stdout).toContain('Found 1 security issue');
  });

  test('exits with failure for JSON findings', () => {
    const result = runCli([vulnerableFile, '--format', 'json']);
    const output = JSON.parse(result.stdout);

    expect(result.status).toBe(1);
    expect(output.summary.total).toBe(1);
  });

  test('exits with failure for SARIF findings', () => {
    const result = runCli([vulnerableFile, '--format', 'sarif']);
    const output = JSON.parse(result.stdout);

    expect(result.status).toBe(1);
    expect(output.version).toBe('2.1.0');
    expect(output.runs[0].results).toHaveLength(1);
  });

  test('exits with success when there are no findings', () => {
    const safeFile = path.join(tempDir, 'safe.js');
    fs.writeFileSync(safeFile, "const command = 'ls -la';");

    const result = runCli([safeFile, '--format', 'json']);
    const output = JSON.parse(result.stdout);

    expect(result.status).toBe(0);
    expect(output.summary.total).toBe(0);
  });

  test('prints the version', () => {
    const result = runCli(['--version']);

    expect(result.status).toBe(0);
    expect(result.stdout.trim()).toBe(require('../package.json').version);
    expect(runCli(['-v']).stdout).toBe(result.stdout);
  });

  test('prints help with the exit codes', () => {
    const result = runCli(['--help']);

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Usage: mcp-lint');
    expect(result.stdout).toContain('Exit codes');
  });

  test('exits with status 2 for a path that does not exist', () => {
    const result = runCli([path.join(tempDir, 'missing')]);

    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Path not found');
    expect(result.stderr).not.toContain('    at ');
  });

  test('exits with status 2 for an unknown output format', () => {
    const result = runCli([vulnerableFile, '--format', 'xml']);

    expect(result.status).toBe(2);
    expect(result.stderr).toContain("Unsupported output format 'xml'");
  });

  test('exits with status 2 when the file named with --config is missing', () => {
    const result = runCli([vulnerableFile, '--config', path.join(tempDir, 'nope.json')]);

    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Configuration file not found');
  });

  test('exits with status 2 for an invalid configuration file', () => {
    const broken = path.join(tempDir, 'broken.json');
    fs.writeFileSync(broken, '{ not json');
    const notObject = path.join(tempDir, 'null.json');
    fs.writeFileSync(notObject, 'null');

    const first = runCli([vulnerableFile, '--config', broken]);
    expect(first.status).toBe(2);
    expect(first.stderr).toContain('Could not read configuration file');

    const second = runCli([vulnerableFile, '--config', notObject]);
    expect(second.status).toBe(2);
    expect(second.stderr).toContain('must contain a JSON object');
  });

  test('uses the configuration file given with --config', () => {
    const config = path.join(tempDir, 'config.json');
    fs.writeFileSync(config, JSON.stringify({ analyzers: { 'command-exec': { enabled: false } } }));

    const result = runCli([vulnerableFile, '--config', config, '--format', 'json']);

    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout).summary.total).toBe(0);
  });

  test('picks up .mcp-lint.json from the scanned directory', () => {
    fs.writeFileSync(
      path.join(tempDir, '.mcp-lint.json'),
      JSON.stringify({ analyzers: { 'command-exec': { enabled: false } } })
    );

    const result = runCli([tempDir, '--format', 'json'], { cwd: os.tmpdir() });

    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout).summary.total).toBe(0);
  });

  test('writes the report to the file named with --output', () => {
    const outputFile = path.join(tempDir, 'report.sarif');
    const result = runCli([vulnerableFile, '--format', 'sarif', '--output', outputFile]);

    expect(result.status).toBe(1);
    expect(JSON.parse(fs.readFileSync(outputFile, 'utf8')).runs[0].results).toHaveLength(1);
  });

  test('exits with status 2 when the output file cannot be written', () => {
    const result = runCli([vulnerableFile, '--output', path.join(tempDir, 'missing-dir', 'report.txt')]);

    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Could not write results');
  });

  test('reports files that could not be analyzed on stderr and keeps stdout parseable', () => {
    fs.writeFileSync(path.join(tempDir, 'broken.js'), 'const = ;');

    const result = runCli([tempDir, '--format', 'json']);

    expect(result.status).toBe(1);
    expect(JSON.parse(result.stdout).summary.total).toBe(1);
    expect(result.stderr).toContain('1 file(s) were not analyzed');
    expect(result.stderr).toContain('broken.js (could not be parsed)');
  });

  test('scans an empty directory without findings', () => {
    const empty = path.join(tempDir, 'empty');
    fs.mkdirSync(empty);

    const result = runCli([empty]);

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('No security issues found');
  });

  test('does not print raw control characters taken from the scanned code', () => {
    const file = path.join(tempDir, 'routes.js');
    fs.writeFileSync(file, "const app = express();\napp.get('/a\\n::error::injected\\u001b[31m', handler);\n");

    const result = runCli([file]);

    expect(result.status).toBe(1);
    expect(result.stdout).not.toMatch(/^::error::/m);
    expect(result.stdout).not.toContain('\u001b[31m');
    expect(result.stdout).toContain('/a\\x0a::error::injected\\x1b[31m');
  });
});

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    encoding: 'utf8',
    ...options
  });
}
