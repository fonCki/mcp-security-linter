const TokenPassthroughAnalyzer = require('../../src/analyzers/token-passthrough');

describe('TokenPassthroughAnalyzer accuracy', () => {
  let analyzer;

  beforeEach(() => {
    analyzer = new TokenPassthroughAnalyzer();
  });

  const run = code => analyzer.analyze('server.js', code);

  describe('false positives', () => {
    test.each([
      ['author names', "const author = 'me'; const authorName = 'x'; console.log(author, authorName);"],
      ['LLM token counts', 'const maxTokens = 100; const tokenCount = 3; console.log(maxTokens, `used ${tokenCount}`);'],
      ['token usage properties', 'console.log(response.usage.total_tokens, usage.promptTokens);'],
      ['tokenizers', 'const tokenizer = load(); console.log(tokenizer);'],
      ['boolean flags', 'const hasToken = !!x; const isAuthenticated = true; console.log(hasToken, isAuthenticated);'],
      ['credential metadata', "const authUrl = 'https://a'; const tokenType = 'bearer'; const tokenFile = '/tmp/t'; console.log(authUrl, tokenType, tokenFile);"],
      ['well-known environment settings', "const port = process.env.PORT || 3000; console.log('listening on', port, process.env.NODE_ENV, process.env.LOG_LEVEL);"],
      ['service addresses from the environment', 'const base = process.env.API_BASE_URL; console.log(base, process.env.MCP_SERVER_PORT);'],
      ['string literals that mention secrets', "console.log('token refreshed'); console.error('Invalid password');"]
    ])('does not flag %s', (_name, code) => {
      expect(run(code)).toHaveLength(0);
    });

    test('still flags authorization values and real secrets', () => {
      const findings = run("const authorization = h(); const authToken = t(); console.log(authorization); console.log(authToken);");
      expect(findings).toHaveLength(2);
    });
  });

  describe('false negatives', () => {
    test.each([
      ['a sensitive property', 'console.log(config.apiKey);', 'apiKey'],
      ['the authorization header', 'console.log(req.headers.authorization);', 'authorization'],
      ['a quoted sensitive property', "console.log(user['password']);", 'password'],
      ['a secret from the environment', 'console.log(process.env.OPENAI_API_KEY);', 'process.env'],
      ['an unknown environment variable', 'const v = process.env.STRIPE_SK; console.log(v);', 'process.env'],
      ['a connection string', 'console.log(process.env.DATABASE_URL);', 'process.env'],
      ['the whole environment', 'console.log(process.env);', 'process.env'],
      ['a fallback expression', "const token = load(); console.log(token || 'none');", 'token'],
      ['JSON.stringify of a secret', 'const apiKey = load(); console.log(JSON.stringify({ apiKey }));', 'apiKey'],
      ['a destructured declaration', 'const { apiKey } = config; console.log(apiKey);', 'apiKey'],
      ['a renamed destructured property', 'const { password: p } = user; console.log(p);', 'password'],
      ['a destructured parameter', 'function f({ token }) { console.log(token); }', 'token']
    ])('detects %s passed to a logger', (_name, code, origin) => {
      const findings = run(code);
      expect(findings).toHaveLength(1);
      expect(findings[0].level).toBe('error');
      expect(findings[0].message).toContain(origin);
    });

    test.each([
      ['this.logger.info', 'class A { f(token) { this.logger.info(token); } }'],
      ['log.debug', 'const log = pino(); const secret = load(); log.debug(secret);'],
      ['ctx.log.error', 'function f(ctx, password) { ctx.log.error(password); }'],
      ['console.trace', 'const secret = load(); console.trace(secret);'],
      ['process.stderr.write', 'const secret = load(); process.stderr.write(secret);']
    ])('recognizes %s as a logging sink', (sink, code) => {
      const findings = run(code);
      expect(findings).toHaveLength(1);
      expect(findings[0].message).toContain(`logging function '${sink}'`);
    });

    test('does not treat Math.log as a logging sink', () => {
      expect(run('const secret = 2; Math.log(secret);')).toHaveLength(0);
    });
  });
});
