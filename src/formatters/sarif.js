const packageJson = require('../../package.json');
const defaultConfig = require('../../defaults.json');

const RULE_DESCRIPTIONS = {
  'command-exec': 'Untrusted input (MCP tool arguments, request parameters or environment variables) flows into a command execution or dynamic code evaluation sink.',
  'command-exec-env': 'A child process is started with the complete process environment, which exposes every environment variable (including secrets) to the command.',
  'token-passthrough': 'A value that looks like a credential (token, API key, password, secret) is passed to a logging function or an outgoing network request.',
  'unauthenticated-endpoint': 'An HTTP route is registered without any recognizable authentication middleware.'
};

/**
 * SARIF artifact locations are URI references: forward slashes, no leading
 * "./", and every path segment percent-encoded.
 */
function toArtifactUri(file) {
  const normalized = String(file).replace(/\\/g, '/').replace(/^(\.\/)+/, '');
  return normalized.split('/').map(encodeURIComponent).join('/');
}

function format(findings) {
  const sarif = {
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: defaultConfig.output.sarif.toolName,
            version: packageJson.version,
            informationUri: defaultConfig.output.sarif.informationUri,
            rules: getRules(findings)
          }
        },
        results: findings.map(finding => ({
          ruleId: finding.ruleId,
          level: mapLevel(finding.level),
          message: {
            text: finding.message
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: toArtifactUri(finding.location.file)
                },
                region: {
                  startLine: Math.max(1, finding.location.line || 1),
                  startColumn: Math.max(1, finding.location.column || 1)
                }
              }
            }
          ]
        }))
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}

function getRules(findings) {
  const rules = Object.create(null);

  findings.forEach(finding => {
    if (!rules[finding.ruleId]) {
      rules[finding.ruleId] = {
        id: finding.ruleId,
        name: finding.ruleId,
        shortDescription: {
          text: finding.ruleId.replace(/-/g, ' ')
        },
        fullDescription: {
          text: RULE_DESCRIPTIONS[finding.ruleId] || finding.ruleId.replace(/-/g, ' ')
        },
        helpUri: `${defaultConfig.output.sarif.informationUri}#features`,
        defaultConfiguration: {
          level: mapLevel(finding.level)
        }
      };
    }
  });

  return Object.values(rules);
}

function mapLevel(level) {
  switch (level) {
    case 'error':
      return 'error';
    case 'warning':
      return 'warning';
    case 'info':
      return 'note';
    default:
      return 'warning';
  }
}

module.exports = { format };
