const CommandExecAnalyzer = require('../../src/analyzers/command-exec');

const MCP_HEADER = `
  const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
  const { exec, spawn } = require('child_process');
  const server = new Server({ name: 'demo' });
`;

function handler(body) {
  return `${MCP_HEADER}
  server.setRequestHandler('tools/call', async (request) => {
    ${body}
  });`;
}

describe('CommandExecAnalyzer accuracy', () => {
  let analyzer;

  beforeEach(() => {
    analyzer = new CommandExecAnalyzer();
  });

  const run = (code, file = 'server.js') => analyzer.analyze(file, code);

  describe('false positives', () => {
    test('does not flag RegExp.prototype.exec on a regex literal', () => {
      expect(run(handler('const m = /a(b)/.exec(request.params.text);'))).toHaveLength(0);
    });

    test('does not flag exec on a variable that holds a regex', () => {
      const code = handler(`
        const matcher = new RegExp('^a');
        const re = /x/g;
        matcher.exec(request.params.text);
        re.exec(request.params.text);
      `);
      expect(run(code)).toHaveLength(0);
    });

    test('does not flag exec on a property that is named like a regex', () => {
      expect(run(handler('this.urlPattern.exec(request.params.url);'))).toHaveLength(0);
    });

    test('still flags exec on the child_process module', () => {
      const code = `
        const cp = require('child_process');
        function handle(req) { cp.exec(req.query.cmd); }
      `;
      expect(run(code)).toHaveLength(1);
    });

    test('does not flag a cheerio/jQuery style $ call', () => {
      const code = `${MCP_HEADER}
        const cheerio = require('cheerio');
        server.setRequestHandler('tools/call', async (request) => {
          const $ = cheerio.load('<html></html>');
          return $(request.params.selector).text();
        });`;
      expect(run(code)).toHaveLength(0);
    });

    test('does not report env: process.env as tainted command input', () => {
      const findings = run(`${MCP_HEADER} spawn('ls', [], { env: process.env });`);
      expect(findings.map(f => f.ruleId)).toEqual(['command-exec-env']);
    });

    test('does not report individual variables forwarded through env', () => {
      expect(run(`${MCP_HEADER} spawn('ls', [], { env: { PATH: process.env.PATH } });`)).toHaveLength(0);
    });

    test('still reports MCP input placed in the child environment', () => {
      const findings = run(handler("spawn('ls', [], { env: request.params.env });"));
      expect(findings).toHaveLength(1);
      expect(findings[0].ruleId).toBe('command-exec');
    });

    test('does not treat boolean checks on tainted input as tainted', () => {
      const code = handler(`
        const allowed = request.params.cmd.startsWith('git');
        exec(allowed ? 'git status' : 'true');
      `);
      expect(run(code)).toHaveLength(0);
    });
  });

  describe('false negatives', () => {
    test.each([
      ['method call on tainted value', 'exec(request.params.cmd.trim());'],
      ['String() conversion', 'exec(String(request.params.cmd));'],
      ['array join', "exec(['git', request.params.branch].join(' '));"],
      ['spread into argument list', "spawn('git', [...request.params.flags]);"],
      ['awaited value', 'const cmd = await request.params.cmd; exec(cmd);'],
      ['concat', "exec('git '.concat(request.params.branch));"]
    ])('detects %s', (_name, body) => {
      const findings = run(handler(body));
      expect(findings).toHaveLength(1);
      expect(findings[0].ruleId).toBe('command-exec');
    });

    test('detects path.join with tainted segment', () => {
      const code = `${MCP_HEADER}
        const path = require('path');
        server.setRequestHandler('tools/call', async (request) => {
          exec(path.join('/usr/bin', request.params.tool));
        });`;
      expect(run(code)).toHaveLength(1);
    });

    test('follows taint into an arrow function assigned to a variable', () => {
      const code = `${MCP_HEADER}
        const runCommand = (cmd) => exec(cmd);
        server.setRequestHandler('tools/call', async (request) => {
          runCommand(request.params.cmd);
        });`;
      const findings = run(code);
      expect(findings).toHaveLength(1);
      expect(code.split('\n')[findings[0].location.line - 1]).toContain('const runCommand');
    });

    test('follows taint into a class method called through this', () => {
      const code = `
        const { execSync } = require('child_process');
        class ToolServer {
          runCommand(cmd) { return execSync(cmd); }
          async handleToolCall(name, args) { return this.runCommand(args.command); }
        }`;
      const findings = run(code);
      expect(findings).toHaveLength(1);
      expect(findings[0].location.line).toBe(4);
    });

    test('detects the $ template tag and $ call imported from execa', () => {
      const code = `
        import { $ } from 'execa';
        export async function handle(args) {
          await $\`ls \${args.dir}\`;
        }`;
      const findings = run(code, 'server.mjs');
      expect(findings).toHaveLength(1);
      expect(findings[0].message).toContain("'$'");
    });

    test('detects a tainted default parameter value target', () => {
      const code = `${MCP_HEADER}
        function runIt(cmd = 'ls') { exec(cmd); }
        server.setRequestHandler('tools/call', async (request) => { runIt(request.params.cmd); });`;
      expect(run(code)).toHaveLength(1);
    });
  });
});
