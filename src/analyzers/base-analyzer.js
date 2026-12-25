const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const { parse: parseTypeScript } = require('@typescript-eslint/typescript-estree');

// File extensions parsed with typescript-estree (handles TS syntax + JSX).
// Plain JS extensions go through Acorn, preserving the parser pipeline
// described in §4.3 of the IWSPA '26 paper. The hybrid resolves the
// limitation noted in §7.3 (Acorn-only parsing failed on TS files) without
// abandoning Acorn for the JS path.
const TS_OR_JSX_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.jsx']);

const TRAVERSAL_SKIP_KEYS = new Set([
  'comments',
  'loc',
  'parent',
  'range',
  'tokens'
]);

const DEFAULT_EXTENSIONS = ['.js', '.cjs', '.mjs', '.ts', '.tsx', '.mts', '.cts', '.jsx'];
const DEFAULT_TEST_PATTERNS = ['.test.', '.spec.', '__tests__'];

// Every analyzer asks for the AST of the same file in turn, so the last
// parse result is kept and reused instead of parsing the file once per
// analyzer. Analyzers must treat the AST as read-only.
const lastParse = { filePath: null, content: null, ast: null };

function toPosix(value) {
  return String(value).replace(/\\/g, '/');
}

function parseWithAcorn(content, sourceType) {
  return acorn.parse(content, {
    ecmaVersion: 'latest',
    sourceType,
    locations: true,
    ranges: true,
    allowHashBang: true,
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: sourceType === 'module'
  });
}

function parseWithTypeScriptEstree(content, filePath) {
  return parseTypeScript(content, {
    comment: false,
    errorOnTypeScriptSyntacticAndSemanticIssues: false,
    filePath,
    jsx: true,
    loc: true,
    range: true,
    sourceType: 'module',
    tokens: false
  });
}

function parseSource(content, filePath = 'file.js') {
  if (lastParse.filePath === filePath && lastParse.content === content) {
    return lastParse.ast;
  }

  const ext = path.extname(filePath).toLowerCase();
  // A UTF-8 byte order mark is not part of the program text.
  const source = content.charCodeAt(0) === 0xFEFF ? content.slice(1) : content;
  let ast = null;

  if (TS_OR_JSX_EXTENSIONS.has(ext)) {
    try {
      ast = parseWithTypeScriptEstree(source, filePath);
    } catch (error) {
      ast = null;
    }
  } else {
    // Plain JavaScript goes through Acorn. Files Acorn rejects as a module
    // (sloppy-mode scripts) are retried as a script, and files that still
    // fail (JSX or TypeScript syntax inside a .js file) get one last try
    // with typescript-estree so they are not skipped silently.
    const attempts = [
      () => parseWithAcorn(source, 'module'),
      () => parseWithAcorn(source, 'script'),
      () => parseWithTypeScriptEstree(source, `${filePath}.jsx`)
    ];

    for (const attempt of attempts) {
      try {
        ast = attempt();
        break;
      } catch (error) {
        ast = null;
      }
    }
  }

  lastParse.filePath = filePath;
  lastParse.content = content;
  lastParse.ast = ast;
  return ast;
}

class BaseAnalyzer {
  constructor(name, options = {}) {
    this.name = name;
    this.enabled = options.enabled !== false;
    this.severity = options.severity || 'warning';

    const globalConfig = options.globalConfig || {};
    this.extensions = options.fileExtensions || globalConfig.fileExtensions || DEFAULT_EXTENSIONS;
    this.testPatterns = options.testFilePatterns || globalConfig.testFilePatterns || DEFAULT_TEST_PATTERNS;
  }

  /**
   * Decide whether a file is analyzed. Test file patterns are matched
   * against the path relative to the scan root when the linter provides it
   * (context.relativePath), so a checkout that happens to live under a
   * directory called "test" is not skipped as a whole, and a top-level
   * "tests/" directory matches the "/tests/" pattern.
   */
  shouldAnalyze(filePath, context = {}) {
    const ext = path.extname(filePath);
    const matchPath = typeof context.relativePath === 'string'
      ? `/${toPosix(context.relativePath)}`
      : toPosix(filePath);

    if (this.testPatterns.some(pattern => matchPath.includes(pattern))) return false;
    return this.extensions.includes(ext);
  }

  analyze(filePath, content) {
    throw new Error('analyze method must be implemented');
  }

  analyzeFile(filePath) {
    if (!fs.existsSync(filePath)) {
      return [];
    }

    const content = fs.readFileSync(filePath, 'utf8');
    return this.analyze(filePath, content);
  }

  createFinding(file, line, column, message, ruleId = null, severity = null) {
    return {
      ruleId: ruleId || this.name,
      level: severity || this.severity,
      message: message,
      location: {
        file: file,
        line: line,
        column: column
      }
    };
  }

  parseAST(content, filePath = 'file.js') {
    return parseSource(content, filePath);
  }

  walkAST(ast, visitors, state = null) {
    if (!ast) return;
    this.traverseAST(ast, state, visitors, false);
  }

  walkRecursiveAST(ast, state, visitors) {
    if (!ast) return;
    this.traverseAST(ast, state, visitors, true);
  }

  traverseAST(node, state, visitors, visitorControlsChildren) {
    if (!this.isASTNode(node)) return;

    const visitor = visitors[node.type];
    const visitChild = child => this.traverseAST(child, state, visitors, visitorControlsChildren);

    if (visitor) {
      visitor(node, state, visitChild);
      if (visitorControlsChildren) return;
    }

    this.traverseChildren(node, state, visitors, visitorControlsChildren);
  }

  traverseChildren(node, state, visitors, visitorControlsChildren) {
    Object.keys(node).forEach(key => {
      if (TRAVERSAL_SKIP_KEYS.has(key)) return;

      const value = node[key];
      if (Array.isArray(value)) {
        value.forEach(child => this.traverseAST(child, state, visitors, visitorControlsChildren));
      } else {
        this.traverseAST(value, state, visitors, visitorControlsChildren);
      }
    });
  }

  isASTNode(value) {
    return value && typeof value.type === 'string';
  }
}

module.exports = BaseAnalyzer;
module.exports.parseSource = parseSource;
module.exports.toPosix = toPosix;
