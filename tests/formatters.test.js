const { formatOutput } = require('../src/formatters');

const finding = {
  ruleId: 'command-exec',
  level: 'error',
  message: 'Dangerous command execution detected.',
  location: {
    file: 'server.ts',
    line: 3,
    column: 10
  }
};

describe('formatters', () => {
  test('formats JSON output with summary counts', () => {
    const output = JSON.parse(formatOutput([finding], 'json'));

    expect(output.summary).toEqual({
      total: 1,
      errors: 1,
      warnings: 0,
      info: 0
    });
    expect(output.findings[0]).toEqual(finding);
  });

  test('formats SARIF output with rules and locations', () => {
    const output = JSON.parse(formatOutput([finding], 'sarif'));

    expect(output.version).toBe('2.1.0');
    expect(output.runs[0].tool.driver.rules[0].id).toBe('command-exec');
    expect(output.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe('server.ts');
    expect(output.runs[0].results[0].locations[0].physicalLocation.region.startLine).toBe(3);
  });

  test('SARIF artifact locations are relative URI references', () => {
    const uri = file => JSON.parse(formatOutput([{ ...finding, location: { ...finding.location, file } }], 'sarif'))
      .runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;

    expect(uri('./src/my server.ts')).toBe('src/my%20server.ts');
    expect(uri('src\\win\\a#b.ts')).toBe('src/win/a%23b.ts');
    expect(uri('app/[id]/route.ts')).toBe('app/%5Bid%5D/route.ts');
  });

  test('SARIF rules carry a description', () => {
    const rule = JSON.parse(formatOutput([finding], 'sarif')).runs[0].tool.driver.rules[0];

    expect(rule.fullDescription.text).toContain('command execution');
    expect(rule.helpUri).toContain('github.com/fonCki/mcp-security-linter');
  });

  test('JSON and SARIF output stay valid for hostile strings', () => {
    const hostile = {
      ...finding,
      message: 'quote " backslash \\ newline \n </script> \u2028 \u0000',
      location: { ...finding.location, file: 'a"b\n.js' }
    };

    expect(JSON.parse(formatOutput([hostile], 'json')).findings[0].message).toBe(hostile.message);
    expect(JSON.parse(formatOutput([hostile], 'sarif')).runs[0].results[0].message.text).toBe(hostile.message);
  });

  test('console output escapes control characters from file names and messages', () => {
    const output = formatOutput([{
      ...finding,
      message: 'first line\n::error::second line \u001b[2J',
      location: { ...finding.location, file: 'evil\r\n::warning::name.js' }
    }], 'console');

    expect(output).not.toMatch(/^::(error|warning)::/m);
    expect(output).not.toContain('\u001b[2J');
    expect(output).toContain('first line\\x0a::error::second line \\x1b[2J');
    expect(output).toContain('evil\\x0d\\x0a::warning::name.js');
  });

  test('formats empty console output', () => {
    expect(formatOutput([], 'console')).toContain('No security issues found');
  });
});
