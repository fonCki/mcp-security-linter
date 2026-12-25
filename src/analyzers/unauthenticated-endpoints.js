const BaseAnalyzer = require('./base-analyzer');

const NAME = 'unauthenticated-endpoints';

const AUTH_MIDDLEWARE_PATTERNS = [
    /auth/i,
    /passport/i,
    /jwt/i,
    /bearer/i,
    /token/i,
    /session/i,
    /protect/i,
    /guard/i,
    /verify/i,
    /login/i,
    /signin/i,
    /admin/i
];

const ROUTE_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'all']);

// Endpoints that are public by design.
const PUBLIC_PATHS = new Set([
    '/', '/health', '/healthz', '/health/live', '/health/ready', '/livez',
    '/readyz', '/ping', '/login', '/register', '/favicon.ico', '/robots.txt'
]);
const PUBLIC_PATH_PREFIXES = ['/.well-known/'];

// Objects whose get/post/put/delete methods are HTTP client or key-value
// calls rather than route registrations: axios.get(url, config),
// cache.put(key, value), searchParams.delete(name, value).
const NON_ROUTER_OBJECT_PATTERN = /(axios|https?|got|ky|superagent|needle|request|fetch|undici|client|agent|cache|store|storage|map|redis|params|headers|cookies|session|nock|sdk)$/i;

// Calls that create a router/application object.
const ROUTER_FACTORY_PATTERN = /^(express|express\.Router|Router|fastify|Fastify|polka|restify\.createServer|new (\w+\.)?(Hono|OpenAPIHono|Router|Elysia|Koa|KoaRouter))$/;

const NON_HANDLER_ARGUMENT_TYPES = new Set([
    'ObjectExpression', 'Literal', 'TemplateLiteral', 'BinaryExpression',
    'UnaryExpression', 'NewExpression'
]);

// Custom patterns from a JSON configuration are plain strings. They are
// matched as case-insensitive substrings rather than compiled to regular
// expressions: the configuration may come from the repository being
// scanned, and an arbitrary expression could be made to backtrack for
// hours. RegExp objects passed through the programmatic API are kept.
function toMatcher(pattern) {
    if (pattern instanceof RegExp) return pattern;
    if (typeof pattern !== 'string' || pattern.length === 0) return null;

    const needle = pattern.toLowerCase();
    return { test: name => String(name).toLowerCase().includes(needle) };
}

function pathIsUnder(routePath, prefix) {
    if (!prefix || prefix === '/' || prefix === '*') return true;
    // Trailing slashes are trimmed with a loop: the prefix comes from the
    // scanned code, and /\/+$/ backtracks quadratically on long runs of "/".
    let end = prefix.length;
    while (end > 0 && prefix[end - 1] === '/') end--;
    const base = prefix.slice(0, end);
    if (base === '') return true;
    return routePath === base || routePath.startsWith(`${base}/`);
}

class UnauthenticatedEndpointsAnalyzer extends BaseAnalyzer {
    constructor(options = {}) {
        super(NAME, options);

        const customPatterns = Array.isArray(options.customAuthPatterns)
            ? options.customAuthPatterns.map(toMatcher).filter(Boolean)
            : [];
        this.authPatterns = [...AUTH_MIDDLEWARE_PATTERNS, ...customPatterns];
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
            return this.analyzeAST(ast, filePath, content);
        } catch (err) {
            console.warn(`AST analysis failed for ${filePath}:`, err.message);
            return [];
        }
    }

    analyzeAST(ast, filePath, content) {
        const self = this;

        const routes = []; // { objName, method, path, localMiddleware, stackSnapshot, location }
        const mounts = []; // { parent, child, prefix, stackSnapshot }

        // Map<objName, Array<{ name, prefix }>> - Current active stack during walk
        const activeStacks = new Map();
        const authGroups = new Set();
        const routerVars = new Set();

        // Calls whose result is consumed (awaited, assigned, returned, ...).
        // A route registration is a statement; `await client.get('/x', opts)`
        // is a request made by an HTTP client.
        const valueUsedCalls = new WeakSet();
        const markUsed = node => {
            if (node && node.type === 'CallExpression') valueUsedCalls.add(node);
        };

        function addToStack(objName, name, prefix) {
            if (!activeStacks.has(objName)) {
                activeStacks.set(objName, []);
            }
            activeStacks.get(objName).push({ name, prefix });
        }

        function getSnapshot(objName) {
            return [...(activeStacks.get(objName) || [])];
        }

        this.walkAST(ast, {
            AwaitExpression(node) { markUsed(node.argument); },
            YieldExpression(node) { markUsed(node.argument); },
            ReturnStatement(node) { markUsed(node.argument); },
            AssignmentExpression(node) { markUsed(node.right); },
            Property(node) { markUsed(node.value); },
            ArrayExpression(node) { node.elements.forEach(markUsed); },
            ArrowFunctionExpression(node) { markUsed(node.body); },
            MemberExpression(node) {
                const prop = self.getPropertyName(node.property);
                if (prop === 'then' || prop === 'catch' || prop === 'finally') markUsed(node.object);
            },

            CallExpression(node) {
                node.arguments.forEach(markUsed);

                if (node.callee.type === 'MemberExpression' && self.getPropertyName(node.callee.property) === 'use') {
                    const objName = self.getRootObjectName(node.callee.object);
                    if (objName) {
                        // app.use('/admin', requireAuth) only protects /admin
                        const first = node.arguments[0];
                        const prefix = first && first.type === 'Literal' && typeof first.value === 'string'
                            ? first.value
                            : null;

                        // Check all arguments
                        node.arguments.forEach(arg => {
                            if (arg.type === 'Identifier') {
                                if (self.isAuthMiddleware(arg.name, authGroups)) {
                                    addToStack(objName, arg.name, prefix);
                                } else {
                                    // Potential router mount
                                    // Record mount with current snapshot of parent stack
                                    mounts.push({
                                        parent: objName,
                                        child: arg.name,
                                        prefix,
                                        stackSnapshot: getSnapshot(objName)
                                    });
                                }
                            } else {
                                // CallExpression / ArrayExpression / SpreadElement etc.
                                // Reuse collectMiddlewareNames so middleware applied
                                // through member-expression callees (e.g.
                                // passport.authenticate('jwt')) is recognized.
                                const candidateNames = self.collectMiddlewareNames(arg);
                                const authName = candidateNames.find(name => self.isAuthMiddleware(name, authGroups));
                                if (authName) {
                                    addToStack(objName, authName, prefix);
                                }
                            }
                        });
                    }
                }

                if (!valueUsedCalls.has(node)) {
                    self.collectRoute(node, routes, getSnapshot, routerVars);
                }
            },

            VariableDeclarator(node) {
                markUsed(node.init);

                if (node.id.type !== 'Identifier' || !node.init) return;

                if (node.init.type === 'ArrayExpression') {
                    const hasAuth = self.collectMiddlewareNames(node.init).some(name => self.isAuthMiddleware(name));
                    if (hasAuth) authGroups.add(node.id.name);
                }

                if (self.isRouterFactory(node.init)) {
                    routerVars.add(node.id.name);
                }
            }
        });

        const findings = [];
        const applies = (entry, routePath) => this.isAuthMiddleware(entry.name, authGroups) &&
            (typeof routePath !== 'string' || pathIsUnder(routePath, entry.prefix));

        routes.forEach(route => {
            // 1. Check local middleware
            const hasLocalAuth = route.localMiddleware.some(m => this.isAuthMiddleware(m, authGroups));
            if (hasLocalAuth) return;

            // 2. Check object stack snapshot (at time of definition)
            const hasObjAuth = route.stackSnapshot.some(entry => applies(entry, route.path));
            if (hasObjAuth) return;

            // 3. Check hierarchy (Parent stacks at time of mount)
            let protectedByParent = false;

            // Find all parents
            const parents = mounts.filter(m => m.child === route.objName);
            for (const mount of parents) {
                if (mount.stackSnapshot.some(entry => applies(entry, mount.prefix || '/'))) {
                    protectedByParent = true;
                    break;
                }
            }

            if (protectedByParent) return;

            const pathValue = route.path || 'dynamic-path';
            if (PUBLIC_PATHS.has(pathValue) || PUBLIC_PATH_PREFIXES.some(prefix => pathValue.startsWith(prefix))) {
                return;
            }

            findings.push(this.createFinding(
                filePath,
                route.location.line,
                route.location.column,
                `Potential unauthenticated endpoint detected: ${route.method.toUpperCase()} ${pathValue}. No obvious authentication middleware found.`,
                'unauthenticated-endpoint',
                'warning'
            ));
        });

        return findings;
    }

    collectRoute(node, routes, getSnapshot, routerVars = new Set()) {
        if (node.callee.type !== 'MemberExpression') return;

        const method = this.getPropertyName(node.callee.property);

        if (node.callee.computed || !ROUTE_METHODS.has(method)) return;
        if (node.arguments.length < 2) return;

        const firstArg = node.arguments[0];
        if (firstArg.type !== 'Literal' && firstArg.type !== 'TemplateLiteral') return;
        if (firstArg.type === 'Literal' && typeof firstArg.value !== 'string') return;

        const pathValue = this.getRoutePath(firstArg);
        // Route paths start with "/" (or "*"); 'https://...' or 'cache-key'
        // as the first argument means this is not a route registration.
        if (pathValue === null) return;

        // The last argument of a route registration is the handler.
        const lastArg = node.arguments[node.arguments.length - 1];
        if (NON_HANDLER_ARGUMENT_TYPES.has(lastArg.type)) return;

        const objName = this.getRootObjectName(node.callee.object);
        const leafName = this.getLeafObjectName(node.callee.object);
        if (!routerVars.has(objName) && leafName && NON_ROUTER_OBJECT_PATTERN.test(leafName)) return;

        const middlewareArgs = node.arguments.slice(1);
        const localMiddleware = [];

        for (const arg of middlewareArgs) {
            localMiddleware.push(...this.collectMiddlewareNames(arg));
        }

        routes.push({
            objName,
            method,
            path: pathValue,
            localMiddleware,
            stackSnapshot: getSnapshot(objName), // Capture current stack
            location: node.loc ? { line: node.loc.start.line, column: node.loc.start.column } : { line: 0, column: 0 }
        });
    }

    /**
     * Route path of a registration: the string itself, a readable form of a
     * template literal ("/files/{...}"), undefined when the path is fully
     * dynamic, or null when the first argument cannot be a route path.
     */
    getRoutePath(node) {
        if (node.type === 'Literal') {
            return /^[/*]/.test(node.value) ? node.value : null;
        }

        const head = node.quasis[0]?.value?.cooked || '';
        if (head === '') return undefined;
        if (!/^[/*]/.test(head)) return null;

        return node.quasis.map(quasi => quasi.value.cooked).join('{...}');
    }

    /**
     * Name of the object a call chain starts from:
     * app.get(...) -> "app", app.get(...).post(...) -> "app".
     */
    getRootObjectName(node) {
        let current = node;
        while (current && current.type === 'CallExpression' && current.callee.type === 'MemberExpression') {
            current = current.callee.object;
        }
        return current && current.type === 'Identifier' ? current.name : undefined;
    }

    getLeafObjectName(node) {
        if (!node) return null;
        if (node.type === 'Identifier') return node.name;
        if (node.type === 'MemberExpression') return this.getPropertyName(node.property);
        return null;
    }

    isRouterFactory(node) {
        if (node.type !== 'CallExpression' && node.type !== 'NewExpression') return false;

        let name = null;
        const callee = node.callee;
        if (callee.type === 'Identifier') {
            name = callee.name;
        } else if (callee.type === 'MemberExpression' && callee.object.type === 'Identifier') {
            name = `${callee.object.name}.${this.getPropertyName(callee.property)}`;
        } else if (callee.type === 'CallExpression' && callee.callee.type === 'Identifier' &&
            callee.callee.name === 'require' && callee.arguments[0]?.value === 'express') {
            // const app = require('express')()
            return true;
        } else if (callee.type === 'MemberExpression' && callee.object.type === 'CallExpression' &&
            callee.object.callee?.name === 'require' && this.getPropertyName(callee.property) === 'Router') {
            // const router = require('express').Router()
            return true;
        }

        if (!name) return false;
        return ROUTER_FACTORY_PATTERN.test(node.type === 'NewExpression' ? `new ${name}` : name);
    }

    isAuthMiddleware(name, authGroups) {
        if (authGroups && authGroups.has(name)) return true;
        return this.authPatterns.some(pattern => pattern.test(name));
    }

    collectMiddlewareNames(node) {
        if (!node) return [];

        if (node.type === 'Identifier') {
            return [node.name];
        }

        if (node.type === 'CallExpression') {
            if (node.callee.type === 'Identifier') return [node.callee.name];
            if (node.callee.type === 'MemberExpression') return [this.getPropertyName(node.callee.property)].filter(Boolean);
        }

        if (node.type === 'ArrayExpression') {
            return node.elements.flatMap(element => this.collectMiddlewareNames(element));
        }

        if (node.type === 'SpreadElement') {
            return this.collectMiddlewareNames(node.argument);
        }

        return [];
    }

    getPropertyName(node) {
        if (!node) return null;
        if (node.type === 'Identifier') return node.name;
        if (node.type === 'Literal') return node.value;
        return null;
    }
}

module.exports = UnauthenticatedEndpointsAnalyzer;
