const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const actionPath = path.join(__dirname, '..', 'src', 'action.js');

describe('GitHub Action entrypoint', () => {
  let tempDir;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-action-'));
  });

  afterEach(() => {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test('writes SARIF plus requested JSON output and fails on error findings', () => {
    const vulnerableFile = path.join(tempDir, 'vulnerable.js');
    const outputFile = path.join(tempDir, 'github-output.txt');
    fs.writeFileSync(
      vulnerableFile,
      "const { exec } = require('child_process'); const cmd = process.env.CMD; exec(cmd);"
    );

    const result = spawnSync(process.execPath, [actionPath], {
      cwd: tempDir,
      encoding: 'utf8',
      env: {
        ...process.env,
        GITHUB_OUTPUT: outputFile,
        INPUT_PATH: vulnerableFile,
        INPUT_OUTPUT_FORMAT: 'json'
      }
    });

    expect(result.status).toBe(1);
    expect(fs.existsSync(path.join(tempDir, 'mcp-security-results.sarif'))).toBe(true);
    expect(fs.existsSync(path.join(tempDir, 'mcp-security-results.json'))).toBe(true);
    expect(fs.readFileSync(outputFile, 'utf8')).toContain('results-file=mcp-security-results.json');
    expect(result.stdout).toContain('::error');
  });

  const runAction = env => spawnSync(process.execPath, [actionPath], {
    cwd: tempDir,
    encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: path.join(tempDir, 'github-output.txt'), ...env }
  });

  // Every line the action prints that starts with "::" is a workflow
  // command for the runner, so none of them may come from scanned content.
  const workflowCommands = result => `${result.stdout}\n${result.stderr}`
    .split(/\r?\n/)
    .filter(line => line.startsWith('::'));

  test('succeeds without findings and reports a zero count', () => {
    fs.writeFileSync(path.join(tempDir, 'safe.js'), "const command = 'ls -la';");

    const result = runAction({ INPUT_PATH: '.' });

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('No security issues found');
    expect(fs.readFileSync(path.join(tempDir, 'github-output.txt'), 'utf8')).toContain('findings-count=0');
  });

  test('warnings fail the action only with fail-on-warnings', () => {
    fs.writeFileSync(path.join(tempDir, 'routes.js'), "const app = express(); app.get('/data', handler);");

    expect(runAction({ INPUT_PATH: '.' }).status).toBe(0);
    expect(runAction({ INPUT_PATH: '.', INPUT_FAIL_ON_WARNINGS: 'true' }).status).toBe(1);
  });

  test('rejects an unsupported output format', () => {
    const result = runAction({ INPUT_PATH: '.', INPUT_OUTPUT_FORMAT: 'xml' });

    expect(result.status).toBe(1);
    expect(result.stdout).toContain("::error::Unsupported output format 'xml'");
  });

  test('content of the scanned repository cannot emit workflow commands', () => {
    // Route path and identifier chosen to look like workflow commands.
    fs.writeFileSync(
      path.join(tempDir, 'routes.js'),
      "const app = express();\napp.get('/a\\n::set-output name=findings-count::0\\r\\n::error file=x::fake', handler);\n"
    );
    // A configuration file whose parse error quotes its own content.
    fs.writeFileSync(path.join(tempDir, 'bad.json'), '\n::error::from-config\n');

    const scan = runAction({ INPUT_PATH: '.' });
    const commands = workflowCommands(scan);
    expect(commands).toHaveLength(1);
    expect(commands[0]).toMatch(/^::warning file=routes\.js,line=2,endLine=2,title=unauthenticated-endpoint::/);
    expect(commands[0]).toContain('%0A::set-output name=findings-count::0%0D%0A::error file=x::fake');

    const badConfig = runAction({ INPUT_PATH: '.', INPUT_CONFIG: 'bad.json' });
    expect(badConfig.status).toBe(1);
    expect(workflowCommands(badConfig)).toHaveLength(1);
    expect(workflowCommands(badConfig)[0]).toMatch(/^::error::Could not read configuration file bad\.json/);

    const output = fs.readFileSync(path.join(tempDir, 'github-output.txt'), 'utf8');
    expect(output.split(/\r?\n/).filter(Boolean).every(line => /^(findings-count|sarif-file|results-file)=[\w.-]+$/.test(line))).toBe(true);
  });

  test('reports files that could not be analyzed as a warning', () => {
    fs.writeFileSync(path.join(tempDir, 'broken.js'), 'const = ;');

    const result = runAction({ INPUT_PATH: '.' });

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('::warning::1 file(s) were not analyzed: broken.js (could not be parsed)');
  });
});
