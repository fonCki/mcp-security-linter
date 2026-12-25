const fs = require('fs');
const os = require('os');
const MCPSecurityLinter = require('./index');
const { formatOutput } = require('./formatters');

const VALID_OUTPUT_FORMATS = new Set(['sarif', 'json', 'console']);

function getInput(name, defaultValue = '') {
  const normalizedName = name.replace(/[- ]/g, '_').toUpperCase();
  const legacyName = name.replace(/ /g, '_').toUpperCase();

  return process.env[`INPUT_${normalizedName}`] ||
    process.env[`INPUT_${legacyName}`] ||
    defaultValue;
}

function setOutput(name, value) {
  const outputFile = process.env.GITHUB_OUTPUT;
  if (outputFile) {
    // One "name=value" line per output; a line break in the value would
    // let it define further outputs, so it is never written as-is.
    const safeValue = String(value).replace(/[\r\n]/g, ' ');
    fs.appendFileSync(outputFile, `${name}=${safeValue}${os.EOL}`);
  } else {
    console.log(`::set-output name=${escapeProperty(name)}::${escapeData(String(value))}`);
  }
}

function info(message) {
  console.log(singleLine(message));
}

function warning(message) {
  console.log(`::warning::${escapeData(String(message))}`);
}

function setFailed(message) {
  // Reported as an error annotation. The text is escaped because it can
  // contain content from the scanned repository (for example a JSON parse
  // error quoting the configuration file).
  console.log(`::error::${escapeData(String(message))}`);
  process.exitCode = 1;
}

function singleLine(value) {
  return String(value).replace(/[\r\n]+/g, ' ');
}

function annotation(level, message, metadata) {
  const props = [
    ['file', metadata.path],
    ['line', metadata.start_line],
    ['endLine', metadata.end_line],
    ['title', metadata.title]
  ]
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([key, value]) => `${key}=${escapeProperty(String(value))}`)
    .join(',');

  console.log(`::${level} ${props}::${escapeData(message)}`);
}

function escapeData(value) {
  return value
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeProperty(value) {
  return escapeData(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

async function run() {
  try {
    const path = getInput('path', '.');
    const configPath = getInput('config', '.mcp-lint.json');
    const failOnWarnings = getInput('fail-on-warnings', 'false') === 'true';
    const outputFormat = getInput('output-format', 'sarif');

    if (!VALID_OUTPUT_FORMATS.has(outputFormat)) {
      throw new Error(`Unsupported output format '${outputFormat}'. Expected one of: sarif, json, console.`);
    }

    if (!fs.existsSync(path)) {
      throw new Error(`Path not found: ${path}`);
    }

    let config = {};
    if (fs.existsSync(configPath)) {
      try {
        config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      } catch (error) {
        throw new Error(`Could not read configuration file ${configPath}: ${error.message}`);
      }
      if (config === null || typeof config !== 'object' || Array.isArray(config)) {
        throw new Error(`Configuration file ${configPath} must contain a JSON object`);
      }
    } else if (configPath !== '.mcp-lint.json') {
      warning(`Configuration file not found: ${configPath}. Using the default configuration.`);
    }

    const linter = new MCPSecurityLinter(config);
    const findings = await linter.analyze(path);

    const skipped = linter.skippedFiles || [];
    if (skipped.length > 0) {
      const listed = skipped.slice(0, 20).map(entry => `${entry.file} (${entry.reason})`).join(', ');
      const more = skipped.length > 20 ? `, and ${skipped.length - 20} more` : '';
      warning(`${skipped.length} file(s) were not analyzed: ${listed}${more}`);
    }

    const sarifOutput = formatOutput(findings, 'sarif');
    const sarifFile = 'mcp-security-results.sarif';
    fs.writeFileSync(sarifFile, sarifOutput);

    const resultsFile = outputFormat === 'sarif' ? sarifFile : `mcp-security-results.${outputFormat}`;
    if (outputFormat !== 'sarif') {
      fs.writeFileSync(resultsFile, formatOutput(findings, outputFormat));
    }

    setOutput('findings-count', findings.length);
    setOutput('sarif-file', sarifFile);
    setOutput('results-file', resultsFile);

    if (findings.length > 0) {
      findings.forEach(finding => {
        const metadata = {
          path: finding.location.file,
          start_line: finding.location.line,
          end_line: finding.location.line,
          annotation_level: finding.level === 'error' ? 'failure' : 'warning',
          message: finding.message,
          title: finding.ruleId
        };

        if (finding.level === 'error') {
          annotation('error', finding.message, metadata);
        } else {
          annotation('warning', finding.message, metadata);
        }
      });

      const hasErrors = findings.some(f => f.level === 'error');
      if (hasErrors || failOnWarnings) {
        setFailed(`Found ${findings.length} security issue(s)`);
      }
    } else {
      info('No security issues found');
    }
  } catch (error) {
    setFailed(error.message);
  }
}

run();
