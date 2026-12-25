const UnauthenticatedEndpointsAnalyzer = require('../../src/analyzers/unauthenticated-endpoints');

describe('UnauthenticatedEndpointsAnalyzer accuracy', () => {
  let analyzer;

  beforeEach(() => {
    analyzer = new UnauthenticatedEndpointsAnalyzer();
  });

  const run = code => analyzer.analyze('server.js', code);
  const paths = findings => findings.map(f => f.message.match(/detected: (\S+ \S+)\./)[1]);

  describe('false positives', () => {
    test.each([
      ['axios requests', "async function f() { const r = await axios.get('https://api.example.com/a', { headers: {} }); await axios.post('/x', body); }"],
      ['HTTP client wrappers', "async function f() { return client.get('/users', opts); }"],
      ['nested client objects', "async function f() { const res = await this.api.http.post('/v2/search', searchBody); }"],
      ['requests with an options object', "api.post('/items', { name: 'x' });"],
      ['promise chains', "api.get('/items', opts).then(r => r.data);"],
      ['Map and cache lookups', "m.get('key', 1); cache.put('key', value); searchParams.delete('a', 'b'); config.get('server.port', 3000);"],
      ['http.get with a callback', "http.get('http://example.com/a', (res) => {});"],
      ['health and discovery endpoints', "const app = express(); app.get('/healthz', h); app.get('/ping', h); app.get('/.well-known/oauth-authorization-server', h);"]
    ])('does not flag %s', (_name, code) => {
      expect(run(code)).toHaveLength(0);
    });

    test('still flags routes on an object created by a router factory even if its name looks like a client', () => {
      const findings = run("const client = express.Router(); client.get('/data', (req, res) => {});");
      expect(paths(findings)).toEqual(['GET /data']);
    });
  });

  describe('false negatives', () => {
    test('auth middleware mounted on a path only protects that path', () => {
      const findings = run(`
        const app = express();
        app.use('/admin', requireAuth);
        app.get('/admin/users', listUsers);
        app.get('/open/data', listData);
      `);
      expect(paths(findings)).toEqual(['GET /open/data']);
    });

    test('auth applied to one mounted router does not protect another', () => {
      const findings = run(`
        const app = express();
        const api = express.Router();
        const pub = express.Router();
        api.get('/x', handler);
        pub.get('/y', handler);
        app.use('/api', requireAuth, api);
        app.use('/pub', pub);
      `);
      expect(paths(findings)).toEqual(['GET /y']);
    });

    test('global auth middleware still protects everything after it', () => {
      const findings = run(`
        const app = express();
        app.get('/before', handler);
        app.use(requireAuth);
        app.get('/after', handler);
      `);
      expect(paths(findings)).toEqual(['GET /before']);
    });

    test('reports chained route registrations (Hono style)', () => {
      const findings = run("const app = new Hono(); app.get('/a', (c) => c.text('x')).post('/b', (c) => c.text('y'));");
      expect(paths(findings).sort()).toEqual(['GET /a', 'POST /b']);
    });

    test('shows template literal route paths', () => {
      const findings = run('const app = express(); app.get(`/files/${prefix}/raw`, handler);');
      expect(paths(findings)).toEqual(['GET /files/{...}/raw']);
    });
  });

  describe('customAuthPatterns', () => {
    const code = "const app = express(); app.get('/a', ensureMember, handler); app.get('/b', other, handler);";

    test('accepts names given as strings in the configuration', () => {
      const custom = new UnauthenticatedEndpointsAnalyzer({ customAuthPatterns: ['EnsureMember'] });
      expect(paths(custom.analyze('server.js', code))).toEqual(['GET /b']);
    });

    test('strings are matched literally, not as regular expressions', () => {
      const custom = new UnauthenticatedEndpointsAnalyzer({ customAuthPatterns: ['.*', '(a+)+$'] });
      expect(paths(custom.analyze('server.js', code))).toEqual(['GET /a', 'GET /b']);
    });

    test('accepts RegExp objects through the programmatic API', () => {
      const custom = new UnauthenticatedEndpointsAnalyzer({ customAuthPatterns: [/^ensure[A-Z]/] });
      expect(paths(custom.analyze('server.js', code))).toEqual(['GET /b']);
    });

    test('ignores entries that are not usable instead of disabling the analyzer', () => {
      const custom = new UnauthenticatedEndpointsAnalyzer({ customAuthPatterns: ['', 42, null] });
      expect(paths(custom.analyze('server.js', code))).toEqual(['GET /a', 'GET /b']);
    });
  });
});
