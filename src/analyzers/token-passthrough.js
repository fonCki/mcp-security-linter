const BaseAnalyzer = require('./base-analyzer');

const NAME = 'token-passthrough';

const SENSITIVE_VAR_PATTERNS = [
    /token/i,
    /api_?key/i,
    /secret/i,
    /password/i,
    /passwd/i,
    /auth/i,
    /credential/i,
    /private_?key/i
];

// Names that contain one of the words above but describe something that is
// not a secret: a person (author), a count or limit of LLM tokens
// (maxTokens, tokenCount), a tokenizer, a boolean flag (hasToken,
// isAuthenticated) or metadata about a credential (authUrl, tokenType).
const NON_SECRET_WORDS = /authors?(?![a-z])|authored|authoring|tokeni[sz](e|er|ers|ed|ing|ation)(?![a-z])|(un)?authenticated|(un)?authori[sz]ed/g;
const TOKEN_QUANTITY_PATTERNS = [
    /^(max|min|num|n|total|input|output|prompt|completion|cached|reasoning|used|remaining|available)_?tokens?(?![a-z])/i,
    /tokens?_?(count|limit|usage|budget|length|size|used|total|max|min|per|estimate|window)/i
];
const BOOLEAN_PREFIX = /^(has|is|should|use|uses|enable|enabled|disable|disabled|require|requires|need|needs|with|without|skip|allow|allows|can|did|was|no)(_|[A-Z])/;
const METADATA_SUFFIX = /(_|[a-z])(type|url|uri|endpoint|path|file|filename|dir|expiry|expires|expiration|expires_?at|expires_?in|ttl|length|count|limit|mode|method|provider|error|errors|required|enabled|status|field|label|prefix|schema|header_?name|env_?(var|name))$/i;

// Environment variables that are routinely logged and never hold a secret.
const NON_SECRET_ENV_NAMES = new Set([
    'NODE_ENV', 'PORT', 'HOST', 'HOSTNAME', 'HOME', 'PATH', 'PWD', 'USER',
    'USERNAME', 'LOGNAME', 'SHELL', 'TERM', 'LANG', 'LANGUAGE', 'TZ', 'CI',
    'DEBUG', 'LOG_LEVEL', 'LOGLEVEL', 'TMPDIR', 'TEMP', 'TMP', 'EDITOR',
    'NODE_OPTIONS', 'NODE_VERSION', 'NODE_PATH', 'VERBOSE', 'ENV',
    'ENVIRONMENT', 'APP_ENV', 'OS', 'PLATFORM'
]);
const NON_SECRET_ENV_SUFFIX = /_(PORT|HOST|HOSTNAME|ENV|ENVIRONMENT|LEVEL|DIR|DIRECTORY|PATH|TIMEOUT|MODE|REGION|VERSION|ENABLED|DISABLED|DEBUG|VERBOSE|NAME|TRANSPORT|INTERVAL|RETRIES|SIZE|LIMIT|ENDPOINT|ORIGIN|DOMAIN|MODEL|FORMAT|LOCALE|BRANCH)$/;
// Addresses of a service. Connection strings such as DATABASE_URL are not
// in this list: they usually embed a password.
const NON_SECRET_ENV_URL = /(^|_)(BASE|API|SERVER|APP|PUBLIC|SITE|CALLBACK|REDIRECT|ISSUER)_?(URL|URI)$/;

const LOGGING_SINKS = [
    /(^|\.)console\.(log|info|warn|error|debug|trace|dir|table)$/,
    /logger\./i,
    /(^|\.)log\.(log|info|warn|warning|error|debug|trace|fatal|verbose|silly)$/,
    /^process\.(stdout|stderr)\.write$/
];

class TokenPassthroughAnalyzer extends BaseAnalyzer {
    constructor(options = {}) {
        super(NAME, options);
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

            while (changed && iterations < MAX_ITERATIONS) {
                changed = false;
                iterations++;
                findings = [];

                const result = this.analyzePass(ast, filePath, content, functionTaints);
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

    analyzePass(ast, filePath, content, existingFunctionTaints) {
        const self = this;
        const findings = [];
        const newFunctionTaints = new Map();

        const state = {
            scopeStack: [new Map()],

            getCurrentScope() {
                return this.scopeStack[this.scopeStack.length - 1];
            },

            isTainted(name) {
                for (let i = this.scopeStack.length - 1; i >= 0; i--) {
                    if (this.scopeStack[i].has(name)) {
                        return this.scopeStack[i].get(name);
                    }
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
            FunctionDeclaration(node, st, c) {
                st.pushScope();
                const funcName = node.id?.name;

                if (existingFunctionTaints.has(funcName)) {
                    const taintedParams = existingFunctionTaints.get(funcName);
                    node.params.forEach((param, index) => {
                        if (taintedParams.has(index) && param.type === 'Identifier') {
                            st.taint(param.name, taintedParams.get(index));
                        }
                    });
                }

                node.params.forEach(param => self.taintSensitiveBinding(param, st));

                c(node.body, st);
                st.popScope();
            },

            ArrowFunctionExpression(node, st, c) {
                st.pushScope();
                node.params.forEach(param => self.taintSensitiveBinding(param, st));
                c(node.body, st);
                st.popScope();
            },

            FunctionExpression(node, st, c) {
                st.pushScope();
                node.params.forEach(param => self.taintSensitiveBinding(param, st));
                c(node.body, st);
                st.popScope();
            },

            VariableDeclarator(node, st, c) {
                if (node.id.type === 'Identifier') {
                    const varName = node.id.name;
                    if (self.isSensitiveName(varName)) {
                        st.taint(varName, varName);
                    } else if (node.init) {
                        if (self.isProcessEnv(node.init)) {
                            st.taint(varName, 'process.env');
                        } else {
                            const result = self.getTaintOrigin(node.init, st.isTainted.bind(st));
                            if (result) st.taint(varName, result.origin);
                        }
                    }
                } else if (node.id.type === 'ObjectPattern') {
                    // const { apiKey, token: t } = config
                    self.taintSensitiveBinding(node.id, st);
                }
                if (node.init) c(node.init, st);
            },

            AssignmentExpression(node, st, c) {
                if (node.left.type === 'Identifier') {
                    const varName = node.left.name;
                    if (self.isProcessEnv(node.right)) {
                        st.taint(varName, 'process.env');
                    } else {
                        const result = self.getTaintOrigin(node.right, st.isTainted.bind(st));
                        if (result) st.taint(varName, result.origin);
                        else if (self.isDefinitelySafeExpression(node.right)) st.untaint(varName);
                    }
                }
                c(node.right, st);
            },

            CallExpression(node, st, c) {
                self.checkCallExpression(node, st.isTainted.bind(st), filePath, findings, content);

                if (node.callee.type === 'Identifier') {
                    const funcName = node.callee.name;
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
            }
        };

        this.walkRecursiveAST(ast, state, visitors);

        return { findings, newFunctionTaints };
    }

    /**
     * True for a read of the environment that may hold a secret:
     * process.env itself, process.env[dynamic], and process.env.NAME unless
     * NAME is a well-known non-secret setting such as PORT or NODE_ENV.
     */
    isProcessEnv(node) {
        if (!node || node.type !== 'MemberExpression') return false;

        const isEnvObject = candidate => candidate &&
            candidate.type === 'MemberExpression' &&
            candidate.object && candidate.object.name === 'process' &&
            this.getPropertyName(candidate.property) === 'env';

        if (isEnvObject(node)) return true;
        if (!isEnvObject(node.object)) return false;

        let envName = null;
        if (!node.computed && node.property.type === 'Identifier') envName = node.property.name;
        else if (node.property.type === 'Literal' && typeof node.property.value === 'string') envName = node.property.value;

        if (envName === null) return true;
        return !this.isNonSecretEnvName(envName);
    }

    isNonSecretEnvName(name) {
        if (SENSITIVE_VAR_PATTERNS.some(pattern => pattern.test(name))) return false;
        const upper = name.toUpperCase();
        return NON_SECRET_ENV_NAMES.has(upper) ||
            NON_SECRET_ENV_SUFFIX.test(upper) ||
            NON_SECRET_ENV_URL.test(upper) ||
            upper.startsWith('NPM_');
    }

    getPropertyName(node) {
        if (!node) return null;
        if (node.type === 'Identifier') return node.name;
        if (node.type === 'Literal') return node.value;
        return null;
    }

    getDottedName(node) {
        if (!node) return null;
        if (node.type === 'Identifier') return node.name;
        if (node.type === 'ThisExpression') return 'this';
        if (node.type === 'MemberExpression' && !node.computed) {
            const object = this.getDottedName(node.object);
            const prop = this.getPropertyName(node.property);
            return object && prop ? `${object}.${prop}` : null;
        }
        return null;
    }

    /**
     * Taint the sensitive names bound by a parameter or declaration target:
     * a plain identifier, a default value, or an object pattern such as
     * { apiKey, token: t = '' }.
     */
    taintSensitiveBinding(target, st) {
        if (!target) return;

        if (target.type === 'TSParameterProperty') return this.taintSensitiveBinding(target.parameter, st);
        if (target.type === 'AssignmentPattern') return this.taintSensitiveBinding(target.left, st);

        if (target.type === 'Identifier') {
            if (this.isSensitiveName(target.name)) st.taint(target.name, target.name);
            return;
        }

        if (target.type === 'ObjectPattern') {
            for (const prop of target.properties) {
                if (prop.type !== 'Property') continue;

                let value = prop.value;
                if (value && value.type === 'AssignmentPattern') value = value.left;

                if (value && value.type === 'Identifier') {
                    const keyName = prop.computed ? null : this.getPropertyName(prop.key);
                    if (this.isSensitiveName(value.name)) st.taint(value.name, value.name);
                    else if (typeof keyName === 'string' && this.isSensitiveName(keyName)) st.taint(value.name, keyName);
                } else {
                    this.taintSensitiveBinding(value, st);
                }
            }
        }
    }

    // Returns { origin: string, source: Node } or null
    getTaintOrigin(node, isTainted) {
        if (!node) return null;

        if (node.type === 'TSAsExpression' ||
            node.type === 'TSTypeAssertion' ||
            node.type === 'TSNonNullExpression' ||
            node.type === 'ChainExpression') {
            return this.getTaintOrigin(node.expression, isTainted);
        }

        if (node.type === 'AwaitExpression' || node.type === 'SpreadElement') {
            return this.getTaintOrigin(node.argument, isTainted);
        }

        if (node.type === 'Identifier') {
            const origin = isTainted(node.name);
            if (origin) return { origin, source: node };
            return null;
        }

        if (node.type === 'Literal') return null;

        if (node.type === 'ConditionalExpression') {
            return this.getTaintOrigin(node.consequent, isTainted) || this.getTaintOrigin(node.alternate, isTainted);
        }

        // JSON.stringify(value) and String(value) keep the secret readable
        if (node.type === 'CallExpression') {
            const callee = this.getDottedName(node.callee);
            if (callee === 'JSON.stringify' || callee === 'String') {
                return this.getTaintOrigin(node.arguments[0], isTainted);
            }
            return null;
        }

        if (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') {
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

        if (this.isProcessEnv(node)) return { origin: 'process.env', source: node };

        // config.apiKey, req.headers.authorization, user['password']
        if (node.type === 'MemberExpression') {
            const prop = node.computed && node.property.type !== 'Literal'
                ? null
                : this.getPropertyName(node.property);
            if (typeof prop === 'string' && this.isSensitiveName(prop)) {
                return { origin: prop, source: node.property.type === 'Identifier' ? node.property : null };
            }
        }

        return null;
    }

    isDefinitelySafeExpression(node) {
        if (!node) return false;

        if (node.type === 'TSAsExpression' ||
            node.type === 'TSTypeAssertion' ||
            node.type === 'TSNonNullExpression' ||
            node.type === 'ChainExpression') {
            return this.isDefinitelySafeExpression(node.expression);
        }

        if (node.type === 'Literal') return true;

        if (node.type === 'TemplateLiteral') {
            return node.expressions.every(expr => this.isDefinitelySafeExpression(expr));
        }

        if (node.type === 'ArrayExpression') {
            return node.elements.every(el => !el || this.isDefinitelySafeExpression(el));
        }

        if (node.type === 'ObjectExpression') {
            return node.properties.every(prop => prop.type === 'Property' && this.isDefinitelySafeExpression(prop.value));
        }

        if (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') {
            return this.isDefinitelySafeExpression(node.left) && this.isDefinitelySafeExpression(node.right);
        }

        return false;
    }

    isSensitiveName(name) {
        if (typeof name !== 'string') return false;
        if (BOOLEAN_PREFIX.test(name)) return false;
        if (TOKEN_QUANTITY_PATTERNS.some(pattern => pattern.test(name))) return false;
        if (METADATA_SUFFIX.test(name)) return false;

        const candidate = name.replace(NON_SECRET_WORDS, '');
        return SENSITIVE_VAR_PATTERNS.some(pattern => pattern.test(candidate));
    }

    checkCallExpression(node, isTainted, filePath, findings, content) {
        let functionName = '';
        if (node.callee.type === 'Identifier') {
            functionName = node.callee.name;
        } else if (node.callee.type === 'MemberExpression') {
            const prop = this.getPropertyName(node.callee.property);
            const obj = node.callee.object.name;
            functionName = obj ? `${obj}.${prop}` : (prop || '');
        }

        // Logging calls are matched on the full dotted name so that
        // this.logger.info(...) and ctx.log.error(...) are recognized.
        const dottedName = this.getDottedName(node.callee) || functionName;
        const isDefiniteSink = LOGGING_SINKS.some(pattern => pattern.test(dottedName)) ||
            /console\.(log|info|warn|error|debug)/.test(functionName) || /logger\./.test(functionName);
        const isNetworkSink = /fetch|axios|http\.get|http\.post|request/.test(functionName);
        if (isDefiniteSink) functionName = dottedName;

        if (isDefiniteSink || isNetworkSink) {
            node.arguments.forEach(arg => {
                const result = this.getTaintOrigin(arg, isTainted);
                if (result) {
                    let varName = 'expression';
                    if (result.source && result.source.type === 'Identifier') {
                        varName = result.source.name;
                    } else if (arg.type === 'Identifier') {
                        varName = arg.name;
                    }

                    this.reportFinding(filePath, arg, varName, result.origin, functionName, findings, isDefiniteSink);
                }
            });
        }
    }

    reportFinding(filePath, node, varName, origin, functionName, findings, isLogging) {
        const location = node.loc ? { line: node.loc.start.line, column: node.loc.start.column } : { line: 0, column: 0 };
        let message = '';
        let severity = 'warning';

        const originText = origin.startsWith('arg:') ? 'function argument' : origin;

        // Hybrid message format to satisfy both legacy and new tests
        if (isLogging) {
            message = `Sensitive variable '${varName}' passed to logging function '${functionName}'. This may leak secrets to logs. Sensitive variable '${varName}' (origin: ${originText}) detected.`;
            severity = 'error';
        } else {
            message = `Sensitive variable '${varName}' passed to external request '${functionName}'. Ensure it is not sent in URL query parameters. Sensitive variable '${varName}' (origin: ${originText}) detected.`;
            severity = 'warning';
        }

        findings.push(this.createFinding(filePath, location.line, location.column, message, 'token-passthrough', severity));
    }
}

module.exports = TokenPassthroughAnalyzer;
