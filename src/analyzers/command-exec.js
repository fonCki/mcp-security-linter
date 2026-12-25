const BaseAnalyzer = require('./base-analyzer');

const NAME = 'command-exec';

// Methods whose result is a boolean, a number or otherwise carries nothing
// of the receiver that could end up in a command line.
const NON_PROPAGATING_METHODS = new Set([
  'includes', 'startsWith', 'endsWith', 'indexOf', 'lastIndexOf', 'test',
  'localeCompare', 'charCodeAt', 'codePointAt', 'search', 'has',
  'hasOwnProperty', 'every', 'some', 'findIndex', 'push', 'unshift',
  'forEach', 'isArray'
]);

// Helpers that return a string built from their arguments.
const STRING_BUILDER_CALLS = new Set([
  'String', 'format', 'util.format', 'String.raw',
  'path.join', 'path.resolve', 'path.normalize',
  'path.posix.join', 'path.win32.join'
]);

// Names that conventionally hold a RegExp, for `.exec()` calls on values
// whose declaration is not visible in the file.
const REGEX_NAME_PATTERN = /((^|_)re|regexp?|pattern|matcher)$/i;

/**
 * MCP-Aware Command Execution Analyzer
 *
 * Detects dangerous command execution patterns in MCP servers, including:
 * - process.env → exec/spawn (original behavior)
 * - MCP tool arguments → exec/spawn (NEW: args.command, destructured params)
 * - env: process.env in exec options (NEW: environment pollution)
 * - execa library support (NEW)
 *
 * @version 2.0.0
 */
class CommandExecAnalyzer extends BaseAnalyzer {
  constructor(options = {}) {
    super(NAME, options);

    // Execution sinks - functions that execute commands
    this.execSinks = new Set([
      'exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork',
      'eval', 'Function',
      'execa', 'execaSync', 'execaCommand', 'execaCommandSync'  // execa library
    ]);
    // `$` is only a sink when it is imported from zx or execa (see
    // trackImportAliases); cheerio/jQuery style `$(selector)` is not.

    // Member expression sinks (object.method patterns)
    this.memberExecSinks = new Set([
      'child_process.exec', 'child_process.execSync',
      'child_process.spawn', 'child_process.spawnSync',
      'child_process.execFile', 'child_process.execFileSync',
      'child_process.fork',
      'cp.exec', 'cp.execSync', 'cp.spawn', 'cp.spawnSync',
      'vm.runInContext', 'vm.runInNewContext', 'vm.runInThisContext',
      'util.promisify'  // promisify(exec) pattern
    ]);

    // MCP handler method names that receive untrusted input
    this.mcpHandlerMethods = new Set([
      'setRequestHandler', 'fallbackRequestHandler',
      'tool', 'tools', 'registerTool',
      'resource', 'resources', 'registerResource', 'readResource',
      'prompt', 'prompts', 'registerPrompt',
      'handle', 'handleToolCall', 'handleRequest',
      'call', 'invoke'
    ]);

    // MCP parameter names that are always tainted
    this.mcpTaintedParams = new Set([
      'args', 'arguments', 'params', 'parameters',
      'request', 'req', 'input', 'payload'
    ]);

    // Common MCP argument properties that flow to commands
    this.mcpCommandProps = new Set([
      'command', 'cmd', 'script', 'shell', 'exec',
      'query', 'sql', 'code', 'expression'
    ]);
  }

  analyze(filePath, content, context = {}) {
    if (!this.shouldAnalyze(filePath, context)) {
      return [];
    }

    const ast = this.parseAST(content, filePath);
    if (!ast) {
      return [];
    }

    try {
      let findings = [];
      let functionTaints = new Map();
      let changed = true;
      let iterations = 0;
      const MAX_ITERATIONS = 10;

      // Pre-analyze to detect MCP handler patterns
      const mcpContext = this.detectMCPPatterns(ast);

      while (changed && iterations < MAX_ITERATIONS) {
        changed = false;
        iterations++;
        findings = [];

        const result = this.analyzePass(ast, filePath, content, functionTaints, mcpContext);
        findings = result.findings;

        for (const [funcName, paramMap] of result.newFunctionTaints) {
          if (!functionTaints.has(funcName)) {
            functionTaints.set(funcName, new Map());
          }

          const currentTaints = functionTaints.get(funcName);
          for (const [paramIndex, origin] of paramMap) {
            if (!currentTaints.has(paramIndex) || currentTaints.get(paramIndex) !== origin) {
              currentTaints.set(paramIndex, origin);
              changed = true;
            }
          }
        }
      }

      return findings;
    } catch (err) {
      console.warn(`AST analysis failed for ${filePath}:`, err.message);
      return [];
    }
  }

  /**
   * Pre-analyze to detect MCP-specific patterns
   * Identifies handler functions, tool definitions, etc.
   */
  detectMCPPatterns(ast) {
    const context = {
      isMCPServer: false,
      handlerFunctions: new Set(),
      toolHandlerParams: new Map()  // Maps param names to their origin
    };

    const self = this;

    this.walkAST(ast, {
      // Detect MCP SDK imports
      ImportDeclaration(node) {
        if (node.source.value && node.source.value.includes('@modelcontextprotocol')) {
          context.isMCPServer = true;
        }
      },

      // Detect require('@modelcontextprotocol/...')
      CallExpression(node) {
        if (node.callee.name === 'require' && node.arguments[0]?.value?.includes('@modelcontextprotocol')) {
          context.isMCPServer = true;
        }

        // Detect handler registrations: server.setRequestHandler(...)
        if (node.callee.type === 'MemberExpression') {
          const methodName = node.callee.property?.name;
          if (self.mcpHandlerMethods.has(methodName)) {
            context.isMCPServer = true;

            // Find the handler function argument
            for (const arg of node.arguments) {
              if (arg.type === 'ArrowFunctionExpression' || arg.type === 'FunctionExpression') {
                // Mark all params of the handler as tainted
                arg.params.forEach(param => {
                  if (param.type === 'Identifier') {
                    context.toolHandlerParams.set(param.name, `mcp-param:${param.name}`);
                  } else if (param.type === 'ObjectPattern') {
                    // Destructured params like ({ args, name }) => ...
                    param.properties.forEach(prop => {
                      if (prop.key?.name) {
                        context.toolHandlerParams.set(prop.key.name, `mcp-destructured:${prop.key.name}`);
                      }
                    });
                  }
                });
              }
            }
          }
        }
      },

      // Detect fallbackRequestHandler = async (request) => ...
      AssignmentExpression(node) {
        if (node.left.type === 'MemberExpression') {
          const propName = node.left.property?.name;
          if (self.mcpHandlerMethods.has(propName)) {
            context.isMCPServer = true;

            if (node.right.type === 'ArrowFunctionExpression' || node.right.type === 'FunctionExpression') {
              node.right.params.forEach(param => {
                if (param.type === 'Identifier') {
                  context.toolHandlerParams.set(param.name, `mcp-param:${param.name}`);
                }
              });
            }
          }
        }
      }
    });

    return context;
  }

  analyzePass(ast, filePath, content, existingFunctionTaints, mcpContext) {
    const self = this;
    const findings = [];
    const newFunctionTaints = new Map();

    // Track variables that are aliases for exec functions (e.g., execPromise = promisify(exec))
    const execAliases = new Set();
    const moduleAliases = new Set(['child_process', 'cp']);
    const templateTagAliases = new Set();
    const templateModuleAliases = new Set();
    const regexVars = new Set();
    const functionNames = new WeakMap();

    const state = {
      scopeStack: [new Map()],
      mcpContext,
      execAliases,
      moduleAliases,
      templateTagAliases,
      templateModuleAliases,
      regexVars,
      functionNames,

      getCurrentScope() {
        return this.scopeStack[this.scopeStack.length - 1];
      },

      isTainted(name) {
        // Check local scopes first
        for (let i = this.scopeStack.length - 1; i >= 0; i--) {
          if (this.scopeStack[i].has(name)) {
            return this.scopeStack[i].get(name);
          }
        }

        // Check MCP handler params (always tainted in MCP context)
        if (this.mcpContext.toolHandlerParams.has(name)) {
          return this.mcpContext.toolHandlerParams.get(name);
        }

        // Check if it's a known MCP tainted parameter name
        if (this.mcpContext.isMCPServer && self.mcpTaintedParams.has(name)) {
          return `mcp-param:${name}`;
        }

        return null;
      },

      taint(name, origin) {
        this.getCurrentScope().set(name, origin);
      },

      untaint(name) {
        for (let i = this.scopeStack.length - 1; i >= 0; i--) {
          if (this.scopeStack[i].has(name)) {
            this.scopeStack[i].delete(name);
            return;
          }
        }
      },

      pushScope() {
        this.scopeStack.push(new Map());
      },

      popScope() {
        this.scopeStack.pop();
      }
    };

    const visitors = {
      ImportDeclaration(node, st) {
        self.trackImportAliases(node, st);
      },

      FunctionDeclaration(node, st, c) {
        st.pushScope();
        self.taintFunctionParams(node, node.id?.name, st, existingFunctionTaints);
        c(node.body, st);
        st.popScope();
      },

      ArrowFunctionExpression(node, st, c) {
        st.pushScope();
        self.taintFunctionParams(node, st.functionNames.get(node), st, existingFunctionTaints);
        c(node.body, st);
        st.popScope();
      },

      FunctionExpression(node, st, c) {
        st.pushScope();
        self.taintFunctionParams(node, st.functionNames.get(node) || node.id?.name, st, existingFunctionTaints);
        c(node.body, st);
        st.popScope();
      },

      // Class methods are registered as `this.<name>` so that a call such as
      // this.runCommand(args.command) carries taint into the method body.
      MethodDefinition(node, st, c) {
        const methodName = self.getPropertyName(node.key);
        if (methodName && node.value && !node.computed) {
          st.functionNames.set(node.value, `this.${methodName}`);
        }
        c(node.value, st);
      },

      VariableDeclarator(node, st, c) {
        if (node.id.type === 'Identifier') {
          const varName = node.id.name;
          if (node.init) {
            if (node.init.type === 'ArrowFunctionExpression' || node.init.type === 'FunctionExpression') {
              // const run = (cmd) => exec(cmd) behaves like a named function
              st.functionNames.set(node.init, varName);
            }
            if (self.isRegexValue(node.init)) {
              st.regexVars.add(varName);
            }

            const requiredSink = self.getRequiredExecSinkName(node.init);
            const requiredTemplateTag = self.getRequiredTemplateTagName(node.init);
            if (self.isRequireOf(node.init, 'child_process')) {
              st.moduleAliases.add(varName);
            }
            // Check for require('zx') namespace alias
            else if (self.isRequireOf(node.init, 'zx')) {
              st.templateModuleAliases.add(varName);
            }
            // Check for require('child_process').exec alias
            else if (requiredSink) {
              st.execAliases.add(varName);
            }
            // Check for require('zx').$ alias
            else if (requiredTemplateTag) {
              st.templateTagAliases.add(varName);
            }
            // Check for promisify(exec) pattern - creates an exec alias
            else if (self.isPromisifiedExec(node.init, st.execAliases)) {
              st.execAliases.add(varName);
            }
            // Check for process.env
            else if (self.isProcessEnv(node.init)) {
              st.taint(varName, 'process.env');
            }
            // Check for MCP arg access: args.command, params.query
            else if (self.isMCPArgAccess(node.init)) {
              const origin = self.getMCPArgOrigin(node.init);
              st.taint(varName, origin);
            }
            // Check regular taint propagation
            else {
              const result = self.getTaintOrigin(node.init, st.isTainted.bind(st));
              if (result) st.taint(varName, result.origin);
            }
          }
        } else if (node.id.type === 'ObjectPattern' && node.init) {
          if (self.isRequireOf(node.init, 'child_process')) {
            self.trackObjectPatternExecAliases(node.id, st.execAliases);
          } else if (self.isRequireOf(node.init, 'zx') || self.isRequireOf(node.init, 'execa')) {
            self.trackObjectPatternTemplateTagAliases(node.id, st.templateTagAliases);
          }

          // Destructuring: const { command, args } = something
          const initTaint = self.getTaintOrigin(node.init, st.isTainted.bind(st));
          const isMCPInit = self.isMCPArgAccess(node.init);

          // Handle each destructured property
          self.handleDestructuredDeclarator(node.id, node.init, st, initTaint, isMCPInit);
        }

        if (node.init) c(node.init, st);
      },

      AssignmentExpression(node, st, c) {
        if (node.left.type === 'Identifier') {
          const varName = node.left.name;
          if (self.isProcessEnv(node.right)) {
            st.taint(varName, 'process.env');
          } else if (self.isMCPArgAccess(node.right)) {
            st.taint(varName, self.getMCPArgOrigin(node.right));
          } else {
            const result = self.getTaintOrigin(node.right, st.isTainted.bind(st));
            if (result) st.taint(varName, result.origin);
            else if (self.isDefinitelySafeExpression(node.right, st.isTainted.bind(st))) st.untaint(varName);
          }
        }
        c(node.right, st);
      },

      CallExpression(node, st, c) {
        // Check for dangerous execution patterns
        self.checkCallExpression(node, st.isTainted.bind(st), filePath, findings, content, st.mcpContext, st.execAliases, st.moduleAliases, st);

        // Check for env option in exec calls
        self.checkExecOptions(node, filePath, findings, st.mcpContext, st.execAliases, st.moduleAliases);

        // Track taint flow through function calls
        const funcName = self.getLocalCalleeName(node.callee);
        if (funcName) {
          node.arguments.forEach((arg, index) => {
            const result = self.getTaintOrigin(arg, st.isTainted.bind(st));
            if (result) {
              if (!newFunctionTaints.has(funcName)) {
                newFunctionTaints.set(funcName, new Map());
              }
              newFunctionTaints.get(funcName).set(index, result.origin);
            }
          });
        }

        node.arguments.forEach(arg => c(arg, st));
        c(node.callee, st);
      },

      NewExpression(node, st, c) {
        self.checkNewExpression(node, st.isTainted.bind(st), filePath, findings, st.mcpContext);

        node.arguments.forEach(arg => c(arg, st));
        c(node.callee, st);
      },

      TaggedTemplateExpression(node, st, c) {
        self.checkTaggedTemplateExpression(
          node,
          st.isTainted.bind(st),
          filePath,
          findings,
          st.mcpContext,
          st.templateTagAliases,
          st.templateModuleAliases
        );

        c(node.tag, st);
        c(node.quasi, st);
      }
    };

    this.walkRecursiveAST(ast, state, visitors);

    return { findings, newFunctionTaints };
  }

  /**
   * Taint the parameters of a function: MCP-style parameter names,
   * destructured parameters, and parameters that received tainted values
   * at a call site seen in an earlier pass (interprocedural flow).
   */
  taintFunctionParams(node, funcName, st, existingFunctionTaints) {
    const callSiteTaints = funcName ? existingFunctionTaints.get(funcName) : null;

    node.params.forEach((param, index) => {
      // function f(cmd = 'ls') / (private cmd: string) in TypeScript
      let target = param;
      if (target.type === 'TSParameterProperty') target = target.parameter;
      if (target.type === 'AssignmentPattern') target = target.left;

      if (target.type === 'Identifier') {
        if (callSiteTaints && callSiteTaints.has(index)) {
          st.taint(target.name, callSiteTaints.get(index));
        }

        if (st.mcpContext.isMCPServer && this.mcpTaintedParams.has(target.name)) {
          st.taint(target.name, `mcp-param:${target.name}`);
        }
      } else if (target.type === 'ObjectPattern') {
        this.handleDestructuredParam(target, st);
      }
    });
  }

  /**
   * Name under which a call is tracked for interprocedural taint:
   * run(x) -> "run", this.run(x) -> "this.run".
   */
  getLocalCalleeName(callee) {
    if (!callee) return null;
    if (callee.type === 'Identifier') return callee.name;

    if (callee.type === 'MemberExpression' && !callee.computed &&
        callee.object?.type === 'ThisExpression') {
      const prop = this.getPropertyName(callee.property);
      return prop ? `this.${prop}` : null;
    }

    return null;
  }

  isRegexValue(node) {
    if (!node) return false;
    if (node.type === 'Literal' && (node.regex || node.value instanceof RegExp)) return true;
    if ((node.type === 'NewExpression' || node.type === 'CallExpression') &&
        node.callee?.type === 'Identifier' && node.callee.name === 'RegExp') {
      return true;
    }
    return false;
  }

  /**
   * `.exec()` is also the RegExp matching method. Returns true when the
   * receiver is a regular expression rather than a process API.
   */
  isRegexExecCall(callee, st, moduleAliases) {
    if (this.getPropertyName(callee.property) !== 'exec') return false;

    const object = callee.object;
    if (this.isRegexValue(object)) return true;

    let name = null;
    if (object?.type === 'Identifier') name = object.name;
    else if (object?.type === 'MemberExpression') name = this.getPropertyName(object.property);

    if (!name || moduleAliases.has(name)) return false;
    if (object.type === 'Identifier' && st?.regexVars?.has(name)) return true;

    return REGEX_NAME_PATTERN.test(name);
  }

  /**
   * Handle destructured parameters like { command, args }
   * Marks relevant properties as tainted
   */
  handleDestructuredParam(pattern, st) {
    if (pattern.type !== 'ObjectPattern') return;

    for (const prop of pattern.properties) {
      if (prop.type === 'Property') {
        const keyName = prop.key?.name;
        const valueName = prop.value?.type === 'Identifier' ? prop.value.name : keyName;

        // Mark MCP command properties as high-priority taint
        if (this.mcpCommandProps.has(keyName)) {
          st.taint(valueName, `mcp-arg:${keyName}`);
        }
        // Mark general MCP params as tainted
        else if (this.mcpTaintedParams.has(keyName)) {
          st.taint(valueName, `mcp-param:${keyName}`);
        }
        // In MCP context, be more aggressive with destructured params
        else if (st.mcpContext.isMCPServer) {
          st.taint(valueName, `mcp-destructured:${keyName}`);
        }
      }
    }
  }

  /**
   * Handle destructuring in variable declarations
   * Handles complex patterns like: { name, arguments: args = {} } = params
   */
  handleDestructuredDeclarator(pattern, init, st, initTaint, isMCPInit) {
    if (pattern.type !== 'ObjectPattern') return;

    // If destructuring from a tainted source, taint all extracted values
    const sourceIsTainted = initTaint || isMCPInit;

    for (const prop of pattern.properties) {
      if (prop.type === 'Property') {
        const keyName = prop.key?.name;
        let valueName = keyName;

        // Handle renamed destructuring: { arguments: args }
        if (prop.value?.type === 'Identifier') {
          valueName = prop.value.name;
        }
        // Handle destructuring with default: { arguments: args = {} }
        else if (prop.value?.type === 'AssignmentPattern') {
          if (prop.value.left?.type === 'Identifier') {
            valueName = prop.value.left.name;
          }
        }

        // Mark as tainted based on context
        if (this.mcpCommandProps.has(keyName)) {
          st.taint(valueName, `mcp-arg:${keyName}`);
        } else if (this.mcpTaintedParams.has(keyName) || keyName === 'arguments') {
          // 'arguments' is commonly used in MCP for tool arguments
          st.taint(valueName, `mcp-param:${keyName}`);
        } else if (sourceIsTainted) {
          st.taint(valueName, initTaint?.origin || `mcp-destructured:${keyName}`);
        } else if (st.mcpContext.isMCPServer) {
          st.taint(valueName, `mcp-destructured:${keyName}`);
        }
      }
    }
  }

  trackImportAliases(node, st) {
    const source = node.source?.value;

    if (this.isZxGlobalsModule(source)) {
      st.templateTagAliases.add('$');
      return;
    }

    if (this.isZxModule(source)) {
      for (const specifier of node.specifiers || []) {
        if (specifier.type === 'ImportNamespaceSpecifier' || specifier.type === 'ImportDefaultSpecifier') {
          if (specifier.local?.name) st.templateModuleAliases.add(specifier.local.name);
        } else if (specifier.type === 'ImportSpecifier') {
          const importedName = this.getPropertyName(specifier.imported);
          const localName = specifier.local?.name;
          if (localName && importedName === '$') {
            st.templateTagAliases.add(localName);
          }
        }
      }
      return;
    }

    if (source === 'execa') {
      for (const specifier of node.specifiers || []) {
        if (specifier.type !== 'ImportSpecifier') continue;
        if (this.getPropertyName(specifier.imported) === '$' && specifier.local?.name) {
          st.templateTagAliases.add(specifier.local.name);
        }
      }
      return;
    }

    if (!this.isChildProcessModule(source)) return;

    for (const specifier of node.specifiers || []) {
      if (specifier.type === 'ImportNamespaceSpecifier' || specifier.type === 'ImportDefaultSpecifier') {
        if (specifier.local?.name) st.moduleAliases.add(specifier.local.name);
      } else if (specifier.type === 'ImportSpecifier') {
        const importedName = this.getPropertyName(specifier.imported);
        const localName = specifier.local?.name;
        if (localName && this.execSinks.has(importedName)) {
          st.execAliases.add(localName);
        }
      }
    }
  }

  trackObjectPatternExecAliases(pattern, execAliases) {
    if (pattern.type !== 'ObjectPattern') return;

    for (const prop of pattern.properties || []) {
      if (prop.type !== 'Property') continue;

      const importedName = this.getPropertyName(prop.key);
      const localName = this.getPatternBindingName(prop.value);

      if (localName && this.execSinks.has(importedName)) {
        execAliases.add(localName);
      }
    }
  }

  trackObjectPatternTemplateTagAliases(pattern, templateTagAliases) {
    if (pattern.type !== 'ObjectPattern') return;

    for (const prop of pattern.properties || []) {
      if (prop.type !== 'Property') continue;

      const importedName = this.getPropertyName(prop.key);
      const localName = this.getPatternBindingName(prop.value);

      if (localName && importedName === '$') {
        templateTagAliases.add(localName);
      }
    }
  }

  getPatternBindingName(node) {
    if (!node) return null;
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'AssignmentPattern') return this.getPatternBindingName(node.left);
    return null;
  }

  getPropertyName(node) {
    if (!node) return null;
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'Literal') return node.value;
    return null;
  }

  isChildProcessModule(source) {
    return source === 'child_process' || source === 'node:child_process';
  }

  isZxModule(source) {
    return source === 'zx';
  }

  isZxGlobalsModule(source) {
    return source === 'zx/globals';
  }

  isRequireOf(node, moduleName) {
    return node?.type === 'CallExpression' &&
      node.callee?.name === 'require' &&
      this.moduleNameMatches(node.arguments?.[0]?.value, moduleName);
  }

  moduleNameMatches(source, moduleName) {
    if (moduleName === 'child_process') return this.isChildProcessModule(source);
    if (moduleName === 'zx') return this.isZxModule(source);
    return source === moduleName || source === `node:${moduleName}`;
  }

  getRequiredExecSinkName(node) {
    if (node?.type !== 'MemberExpression') return null;
    if (!this.isRequireOf(node.object, 'child_process')) return null;

    const propName = this.getPropertyName(node.property);
    return this.execSinks.has(propName) ? propName : null;
  }

  getRequiredTemplateTagName(node) {
    if (node?.type !== 'MemberExpression') return null;
    if (!this.isRequireOf(node.object, 'zx')) return null;

    const propName = this.getPropertyName(node.property);
    return propName === '$' ? propName : null;
  }

  /**
   * Check if node is accessing MCP arguments (args.command, params.query)
   */
  isMCPArgAccess(node) {
    if (node.type !== 'MemberExpression') return false;

    const objName = node.object?.name;

    // args.command, args.query, etc.
    if (this.mcpTaintedParams.has(objName)) {
      return true;
    }

    // params.args.command (nested)
    if (node.object?.type === 'MemberExpression') {
      return this.isMCPArgAccess(node.object);
    }

    return false;
  }

  /**
   * Get origin description for MCP arg access
   */
  getMCPArgOrigin(node) {
    if (node.type !== 'MemberExpression') return null;

    const parts = [];
    let current = node;

    while (current.type === 'MemberExpression') {
      if (current.property?.name) {
        parts.unshift(current.property.name);
      }
      current = current.object;
    }

    if (current.type === 'Identifier') {
      parts.unshift(current.name);
    }

    return `mcp-arg:${parts.join('.')}`;
  }

  isProcessEnv(node) {
    if (node.type === 'MemberExpression') {
      // process.env.X
      if (node.object.type === 'MemberExpression' &&
        node.object.object?.name === 'process' &&
        node.object.property?.name === 'env') {
        return true;
      }
      // Direct process.env
      if (node.object?.name === 'process' && node.property?.name === 'env') {
        return true;
      }
    }
    return false;
  }

  getTaintOrigin(node, isTainted) {
    if (!node) return null;

    if (node.type === 'TSAsExpression' ||
        node.type === 'TSTypeAssertion' ||
        node.type === 'TSNonNullExpression' ||
        node.type === 'ChainExpression') {
      return this.getTaintOrigin(node.expression, isTainted);
    }

    if (node.type === 'AwaitExpression' ||
        node.type === 'SpreadElement' ||
        node.type === 'YieldExpression') {
      return this.getTaintOrigin(node.argument, isTainted);
    }

    if (node.type === 'Identifier') {
      const origin = isTainted(node.name);
      if (origin) return { origin, source: node };
      return null;
    }

    if (node.type === 'Literal') return null;

    if (node.type === 'CallExpression') {
      return this.getCallTaintOrigin(node, isTainted);
    }

    // Check MCP arg access
    if (this.isMCPArgAccess(node)) {
      return { origin: this.getMCPArgOrigin(node), source: node };
    }

    if (node.type === 'ConditionalExpression') {
      return this.getTaintOrigin(node.consequent, isTainted) || this.getTaintOrigin(node.alternate, isTainted);
    }

    if (node.type === 'BinaryExpression') {
      return this.getTaintOrigin(node.left, isTainted) || this.getTaintOrigin(node.right, isTainted);
    }

    // Handle params || {} pattern (LogicalExpression)
    if (node.type === 'LogicalExpression') {
      return this.getTaintOrigin(node.left, isTainted) || this.getTaintOrigin(node.right, isTainted);
    }

    if (node.type === 'TemplateLiteral') {
      for (const expr of node.expressions) {
        const result = this.getTaintOrigin(expr, isTainted);
        if (result) return result;
      }
    }

    if (node.type === 'ObjectExpression') {
      for (const prop of node.properties) {
        if (prop.type === 'Property') {
          const result = this.getTaintOrigin(prop.value, isTainted);
          if (result) return result;
        }
      }
    }

    if (node.type === 'ArrayExpression') {
      for (const el of node.elements) {
        if (el) {
          const result = this.getTaintOrigin(el, isTainted);
          if (result) return result;
        }
      }
    }

    if (node.type === 'MemberExpression') {
      // Check for tainted object access
      const objTaint = this.getTaintOrigin(node.object, isTainted);
      if (objTaint) return objTaint;
    }

    if (this.isProcessEnv(node)) return { origin: 'process.env', source: node };

    return null;
  }

  /**
   * Taint carried by the result of a call: a method called on a tainted
   * value (args.cmd.trim(), [..., args.x].join(' ')) and helpers that build
   * a string from their arguments (String(x), path.join(a, x), a.concat(x)).
   * Any other call is treated as returning a clean value.
   */
  getCallTaintOrigin(node, isTainted) {
    const callee = node.callee;
    if (!callee) return null;

    if (callee.type === 'MemberExpression') {
      const method = this.getPropertyName(callee.property);

      if (!callee.computed && !NON_PROPAGATING_METHODS.has(method)) {
        const receiverTaint = this.getTaintOrigin(callee.object, isTainted);
        if (receiverTaint) return receiverTaint;
      }

      if (method === 'concat') {
        return this.getFirstArgumentTaint(node, isTainted);
      }
    }

    const name = this.getDottedName(callee);
    if (name && STRING_BUILDER_CALLS.has(name)) {
      return this.getFirstArgumentTaint(node, isTainted);
    }

    return null;
  }

  getFirstArgumentTaint(node, isTainted) {
    for (const arg of node.arguments) {
      const result = this.getTaintOrigin(arg, isTainted);
      if (result) return result;
    }
    return null;
  }

  getDottedName(node) {
    if (!node) return null;
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'MemberExpression' && !node.computed) {
      const object = this.getDottedName(node.object);
      const prop = this.getPropertyName(node.property);
      return object && prop ? `${object}.${prop}` : null;
    }
    return null;
  }

  /**
   * Taint of one argument of an execution sink. In an options object the
   * `env` entry is skipped when it only forwards process.env: that is the
   * child's environment, not part of the command, and it is reported
   * separately by the command-exec-env rule.
   */
  getSinkArgumentTaint(arg, isTainted) {
    if (arg.type !== 'ObjectExpression') {
      return this.getTaintOrigin(arg, isTainted);
    }

    for (const prop of arg.properties) {
      if (prop.type !== 'Property') continue;

      const result = this.getTaintOrigin(prop.value, isTainted);
      if (!result) continue;
      if (this.getPropertyName(prop.key) === 'env' && result.origin === 'process.env') continue;

      return result;
    }

    return null;
  }

  isDefinitelySafeExpression(node, isTainted) {
    if (!node) return false;

    if (node.type === 'TSAsExpression' ||
        node.type === 'TSTypeAssertion' ||
        node.type === 'TSNonNullExpression' ||
        node.type === 'ChainExpression') {
      return this.isDefinitelySafeExpression(node.expression, isTainted);
    }

    if (node.type === 'Literal') return true;

    if (node.type === 'TemplateLiteral') {
      return node.expressions.every(expr => this.isDefinitelySafeExpression(expr, isTainted));
    }

    if (node.type === 'ArrayExpression') {
      return node.elements.every(el => !el || this.isDefinitelySafeExpression(el, isTainted));
    }

    if (node.type === 'ObjectExpression') {
      return node.properties.every(prop => {
        if (prop.type !== 'Property') return false;
        return this.isDefinitelySafeExpression(prop.value, isTainted);
      });
    }

    if (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') {
      return this.isDefinitelySafeExpression(node.left, isTainted) &&
        this.isDefinitelySafeExpression(node.right, isTainted);
    }

    return false;
  }

  checkCallExpression(node, isTainted, filePath, findings, content, mcpContext, execAliases = new Set(), moduleAliases = new Set(), st = null) {
    let functionName = '';
    let isExecSink = false;
    const templateTagAliases = st?.templateTagAliases || new Set();
    const templateModuleAliases = st?.templateModuleAliases || new Set();

    if (node.callee.type === 'Identifier') {
      functionName = node.callee.name;
      isExecSink = this.execSinks.has(functionName) ||
        execAliases.has(functionName) ||
        templateTagAliases.has(functionName);
    } else if (node.callee.type === 'MemberExpression' && this.isRegexExecCall(node.callee, st, moduleAliases)) {
      // someRegex.exec(text) is pattern matching, not process execution
      isExecSink = false;
    } else if (node.callee.type === 'MemberExpression') {
      const prop = this.getPropertyName(node.callee.property);
      const obj = node.callee.object?.name;
      functionName = obj ? `${obj}.${prop}` : prop;

      isExecSink = this.memberExecSinks.has(functionName) ||
        this.execSinks.has(prop) ||
        execAliases.has(prop) ||
        (moduleAliases.has(obj) && this.execSinks.has(prop)) ||
        (prop === '$' && templateModuleAliases.has(obj)) ||
        /^(exec|execSync|spawn|spawnSync|eval)$/.test(prop);
    }

    // Also check for promisified exec patterns
    if (node.callee.type === 'CallExpression') {
      // promisify(exec)(cmd) pattern
      if (node.callee.callee?.name === 'promisify' || functionName.includes('promisify')) {
        isExecSink = true;
        functionName = 'promisified-exec';
      }
    }

    if (isExecSink) {
      node.arguments.forEach((arg, index) => {
        const result = this.getSinkArgumentTaint(arg, isTainted);
        if (result) {
          this.reportFinding(filePath, arg, functionName, result.origin, findings, mcpContext);
        }
      });
    }
  }

  checkNewExpression(node, isTainted, filePath, findings, mcpContext) {
    const functionName = this.getCalleeName(node.callee);
    if (functionName !== 'Function') return;

    node.arguments.forEach(arg => {
      const result = this.getTaintOrigin(arg, isTainted);
      if (result) {
        this.reportFinding(filePath, arg, 'new Function', result.origin, findings, mcpContext);
      }
    });
  }

  checkTaggedTemplateExpression(
    node,
    isTainted,
    filePath,
    findings,
    mcpContext,
    templateTagAliases = new Set(),
    templateModuleAliases = new Set()
  ) {
    const functionName = this.getTemplateTagName(node.tag, templateTagAliases, templateModuleAliases);
    if (!functionName) return;

    const result = this.getTaintOrigin(node.quasi, isTainted);
    if (result) {
      this.reportFinding(filePath, node.quasi, functionName, result.origin, findings, mcpContext);
    }
  }

  getCalleeName(callee) {
    if (!callee) return '';
    if (callee.type === 'Identifier') return callee.name;
    if (callee.type === 'MemberExpression') return this.getPropertyName(callee.property) || '';
    return '';
  }

  getTemplateTagName(tag, templateTagAliases, templateModuleAliases) {
    if (!tag) return '';

    if (tag.type === 'Identifier') {
      return templateTagAliases.has(tag.name) ? tag.name : '';
    }

    if (tag.type === 'MemberExpression') {
      const prop = this.getPropertyName(tag.property);
      const obj = tag.object?.name;
      if (prop === '$' && templateModuleAliases.has(obj)) {
        return `${obj}.${prop}`;
      }
    }

    return '';
  }

  /**
   * Check for dangerous patterns in exec options
   * Specifically: { env: process.env, shell: true }
   */
  checkExecOptions(node, filePath, findings, mcpContext, execAliases = new Set(), moduleAliases = new Set()) {
    let functionName = '';
    let isExecCall = false;

    if (node.callee.type === 'Identifier') {
      functionName = node.callee.name;
      isExecCall = this.execSinks.has(functionName) || execAliases.has(functionName);
    } else if (node.callee.type === 'MemberExpression') {
      const prop = this.getPropertyName(node.callee.property);
      const obj = node.callee.object?.name;
      functionName = prop;
      isExecCall = this.execSinks.has(prop) ||
        this.memberExecSinks.has(`${obj}.${prop}`) ||
        (moduleAliases.has(obj) && this.execSinks.has(prop));
    }

    if (!isExecCall) return;

    // Look for options object in arguments
    for (const arg of node.arguments) {
      if (arg.type === 'ObjectExpression') {
        let hasEnvProcessEnv = false;
        let hasShellTrue = false;
        let envNode = null;

        for (const prop of arg.properties) {
          if (prop.type !== 'Property') continue;

          const keyName = this.getPropertyName(prop.key);

          // Check for env: process.env
          if (keyName === 'env') {
            if (this.isProcessEnvDirect(prop.value)) {
              hasEnvProcessEnv = true;
              envNode = prop;
            }
          }

          // Check for shell: true
          if (keyName === 'shell' && prop.value?.value === true) {
            hasShellTrue = true;
          }
        }

        // Report if env: process.env is passed (environment pollution risk)
        if (hasEnvProcessEnv) {
          const severity = hasShellTrue ? 'error' : 'warning';
          const message = hasShellTrue
            ? `Dangerous execution: '${functionName}' with shell: true and env: process.env exposes all environment variables to shell execution`
            : `Environment pollution risk: '${functionName}' called with env: process.env passes all environment variables`;

          findings.push(this.createFinding(
            filePath,
            envNode?.loc?.start?.line || node.loc?.start?.line || 0,
            envNode?.loc?.start?.column || node.loc?.start?.column || 0,
            message,
            'command-exec-env',
            severity
          ));
        }
      }
    }
  }

  /**
   * Check if node is exactly process.env (not process.env.X)
   */
  isProcessEnvDirect(node) {
    return node.type === 'MemberExpression' &&
      node.object?.name === 'process' &&
      node.property?.name === 'env';
  }

  /**
   * Check if node is promisify(exec) or similar pattern
   */
  isPromisifiedExec(node, execAliases = new Set()) {
    if (node.type !== 'CallExpression') return false;

    // promisify(exec)
    if (node.callee?.name === 'promisify' ||
        (node.callee?.property?.name === 'promisify')) {
      const arg = node.arguments[0];
      if (arg?.type === 'Identifier' && (this.execSinks.has(arg.name) || execAliases.has(arg.name))) {
        return true;
      }
      // child_process.exec
      if (arg?.type === 'MemberExpression' && this.execSinks.has(this.getPropertyName(arg.property))) {
        return true;
      }
    }

    // util.promisify(exec)
    if (node.callee?.type === 'MemberExpression' &&
        node.callee.property?.name === 'promisify') {
      const arg = node.arguments[0];
      if (arg?.type === 'Identifier' && (this.execSinks.has(arg.name) || execAliases.has(arg.name))) {
        return true;
      }
    }

    return false;
  }

  reportFinding(filePath, node, functionName, origin, findings, mcpContext) {
    const location = node.loc ? { line: node.loc.start.line, column: node.loc.start.column } : { line: 0, column: 0 };

    let message = `Dangerous command execution detected in '${functionName}'. `;

    // Provide more descriptive message based on origin type
    if (origin.startsWith('mcp-arg:')) {
      const argPath = origin.replace('mcp-arg:', '');
      message += `MCP tool argument '${argPath}' flows into shell command. This allows prompt injection attacks.`;
    } else if (origin.startsWith('mcp-param:')) {
      const paramName = origin.replace('mcp-param:', '');
      message += `MCP handler parameter '${paramName}' flows into shell command. User input must be validated.`;
    } else if (origin.startsWith('mcp-destructured:')) {
      const prop = origin.replace('mcp-destructured:', '');
      message += `Destructured property '${prop}' from MCP request flows into shell command.`;
    } else {
      message += `Tainted input from '${origin}' flows into this command.`;
    }

    const severity = 'error';

    findings.push(this.createFinding(filePath, location.line, location.column, message, 'command-exec', severity));
  }
}

module.exports = CommandExecAnalyzer;
