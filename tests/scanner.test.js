const fs = require('fs');
const os = require('os');
const path = require('path');
const MCPSecurityLinter = require('../src/index');
const BaseAnalyzer = require('../src/analyzers/base-analyzer');

const VULNERABLE = "const { exec } = require('child_process'); exec(process.env.CMD);\n";

describe('file discovery and configuration', () => {
  let tempDir;

  const write = (relativePath, content = VULNERABLE) => {
    const file = path.join(tempDir, relativePath);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
    return file;
  };

  const scan = async (config = {}, target = tempDir) => {
    const linter = new MCPSecurityLinter(config);
    const findings = await linter.analyze(target);
    return { linter, findings, files: [...new Set(findings.map(f => path.relative(target, f.location.file).replace(/\\/g, '/')))] };
  };

  beforeEach(() => {
    // realpath: os.tmpdir() is itself a symbolic link on some systems
    tempDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-')));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  test('a directory whose name ends in .js does not abort the scan', async () => {
    write('weird.js/readme.txt', 'not code');
    write('src/a.js');

    const { files } = await scan();
    expect(files).toEqual(['src/a.js']);
  });

  test('glob characters in the target path are taken literally', async () => {
    write('app/[id]/(group)/route.js');

    const { files } = await scan({}, path.join(tempDir, 'app', '[id]'));
    expect(files).toEqual(['(group)/route.js']);
  });

  test('a single configured extension still matches files', async () => {
    write('a.js');
    write('b.ts');

    const { files } = await scan({ global: { fileExtensions: ['.js'] } });
    expect(files).toEqual(['a.js']);
  });

  test('extensions that are not plain extensions are ignored', async () => {
    write('a.js');
    const outside = path.join(path.dirname(tempDir), `${path.basename(tempDir)}-outside.js`);
    fs.writeFileSync(outside, VULNERABLE);

    try {
      const { files } = await scan({ global: { fileExtensions: ['.js', `.js,../${path.basename(outside)}`, '/**'] } });
      expect(files).toEqual(['a.js']);
    } finally {
      fs.rmSync(outside, { force: true });
    }
  });

  test('default excludes apply inside the scanned tree only', async () => {
    write('node_modules/pkg/index.js');
    write('packages/a/node_modules/pkg/index.js');
    write('dist/bundle.js');
    write('src/a.js');

    expect((await scan()).files).toEqual(['src/a.js']);

    // Scanning a directory that is itself called "dist" still works.
    expect((await scan({}, path.join(tempDir, 'dist'))).files).toEqual(['bundle.js']);
  });

  test('test file patterns are matched relative to the scanned directory', async () => {
    const project = path.join('work', 'test', 'project');
    write(path.join(project, 'src', 'a.js'));
    write(path.join(project, 'tests', 'helper.js'));
    write(path.join(project, 'test', 'helper.js'));
    write(path.join(project, 'src', 'a.test.js'));

    // The checkout lives below a directory called "test": only the test
    // files inside the project are skipped.
    const { files } = await scan({}, path.join(tempDir, project));
    expect(files).toEqual(['src/a.js']);
  });

  test('a file passed explicitly is analyzed even inside a tests directory', async () => {
    const file = write('tests/helper.js');
    const { findings } = await scan({}, file);
    expect(findings.length).toBeGreaterThan(0);
  });

  test('symbolic links that leave the scanned tree are not followed', async () => {
    const outsideDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-outside-')));
    try {
      fs.writeFileSync(path.join(outsideDir, 'secret.js'), VULNERABLE);
      write('src/a.js');
      try {
        fs.symlinkSync(path.join(outsideDir, 'secret.js'), path.join(tempDir, 'src', 'link.js'));
        fs.symlinkSync(path.join(tempDir, 'src', 'a.js'), path.join(tempDir, 'src', 'inside.js'));
      } catch (error) {
        return; // symbolic links are not available on this platform
      }

      const { files } = await scan();
      expect(files).toEqual(['src/a.js', 'src/inside.js']);
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  test('oversized and unparseable files are skipped and reported', async () => {
    write('src/a.js');
    write('src/big.js', `${VULNERABLE}// ${'x'.repeat(4096)}\n`);
    write('src/broken.js', 'const = ;');

    const { linter, files } = await scan({ global: { maxFileSize: 1024 } });
    expect(files).toEqual(['src/a.js']);
    expect(linter.skippedFiles.map(entry => [path.basename(entry.file), entry.reason]).sort()).toEqual([
      ['big.js', 'larger than 1024 bytes'],
      ['broken.js', 'could not be parsed']
    ]);
  });

  test('maxFileSize 0 disables the size limit', async () => {
    write('src/big.js', `${VULNERABLE}// ${'x'.repeat(4096)}\n`);
    const { linter, files } = await scan({ global: { maxFileSize: 0 } });
    expect(files).toEqual(['src/big.js']);
    expect(linter.skippedFiles).toEqual([]);
  });

  test('deeply nested input is reported as skipped instead of crashing', async () => {
    write('src/deep.js', `x = ${'('.repeat(20000)}1${')'.repeat(20000)};`);
    const { linter, findings } = await scan();
    expect(findings).toEqual([]);
    expect(linter.skippedFiles).toHaveLength(1);
  });

  describe('configuration merging', () => {
    test('rejects a configuration that is not an object', () => {
      expect(() => new MCPSecurityLinter([])).toThrow('Configuration must be a JSON object');
      expect(() => new MCPSecurityLinter('x')).toThrow('Configuration must be a JSON object');
      expect(() => new MCPSecurityLinter(null)).not.toThrow();
    });

    test('ignores prototype keys and malformed sections', () => {
      const config = JSON.parse('{"analyzers":{"__proto__":{"polluted":true},"command-exec":"off"},"global":{"fileExtensions":"js"}}');
      const linter = new MCPSecurityLinter(config);

      expect({}.polluted).toBeUndefined();
      expect(linter.config.analyzers.polluted).toBeUndefined();
      expect(linter.config.analyzers['command-exec'].enabled).toBe(true);
      expect(linter.config.global.fileExtensions).toContain('.js');
    });

    test('disabling an analyzer removes its findings', async () => {
      write('a.js');
      expect((await scan({ analyzers: { 'command-exec': { enabled: false } } })).findings).toHaveLength(0);
      expect((await scan({ 'command-exec': { enabled: false } })).findings).toHaveLength(0);
    });
  });
});

describe('parser', () => {
  const analyzer = new BaseAnalyzer('test');
  const parses = (code, file) => analyzer.parseAST(code, file) !== null;

  test.each([
    ['byte order mark', '\uFEFFconst a = 1;', 'a.js'],
    ['byte order mark before a hashbang', '\uFEFF#!/usr/bin/env node\nconst a = 1;', 'a.js'],
    ['top-level return (CommonJS)', 'if (done) return;\nconst a = 1;', 'a.js'],
    ['sloppy-mode script', 'with (a) { b = 1; }', 'a.js'],
    ['top-level await', 'const a = await load();', 'a.mjs'],
    ['class static block', 'class A { static #x = 1; static { A.y = 2; } }', 'a.js'],
    ['import attributes', 'import data from "./a.json" with { type: "json" };', 'a.mjs'],
    ['JSX inside a .js file', 'const el = <div onClick={() => run()} />;', 'a.js'],
    ['TypeScript decorators and enums', '@dec class X { constructor(private a: string) {} }\nenum E { A }', 'a.ts'],
    ['CRLF line endings and non-ASCII identifiers', 'const 变量 = 1;\r\nconst b = 变量; // 🚀\r\n', 'a.js']
  ])('parses %s', (_name, code, file) => {
    expect(parses(code, file)).toBe(true);
  });

  test('returns null for invalid source', () => {
    expect(parses('const = ;', 'a.js')).toBe(false);
    expect(parses('const = ;', 'a.ts')).toBe(false);
  });
});
