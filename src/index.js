const fs = require('fs');
const path = require('path');
const glob = require('glob');

const { parseSource } = require('./analyzers/base-analyzer');

const DEFAULT_CONFIG = require('../defaults.json');

// Keys that must never be copied from a user-supplied configuration object.
const UNSAFE_CONFIG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// Extensions end up inside a glob pattern, so only plain ones are accepted.
const SAFE_EXTENSION = /^\.[A-Za-z0-9_+-]+$/;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

class MCPSecurityLinter {
  constructor(config = {}) {
    this.analyzers = [];
    this.config = this.mergeConfig(config);
    this.loadAnalyzers();
  }

  mergeConfig(userConfig) {
    if (userConfig === undefined || userConfig === null) {
      userConfig = {};
    }
    if (!isPlainObject(userConfig)) {
      throw new TypeError('Configuration must be a JSON object');
    }

    const merged = JSON.parse(JSON.stringify(DEFAULT_CONFIG));

    if (isPlainObject(userConfig.global)) {
      merged.global = { ...merged.global, ...userConfig.global };
    }

    if (isPlainObject(userConfig.analyzers)) {
      Object.keys(userConfig.analyzers).forEach(key => {
        if (UNSAFE_CONFIG_KEYS.has(key) || !isPlainObject(userConfig.analyzers[key])) return;

        if (Object.prototype.hasOwnProperty.call(merged.analyzers, key)) {
          merged.analyzers[key] = { ...merged.analyzers[key], ...userConfig.analyzers[key] };
        } else {
          merged.analyzers[key] = userConfig.analyzers[key];
        }
      });
    }

    Object.keys(DEFAULT_CONFIG.analyzers).forEach(analyzerKey => {
      if (isPlainObject(userConfig[analyzerKey])) {
        merged.analyzers[analyzerKey] = {
          ...merged.analyzers[analyzerKey],
          ...userConfig[analyzerKey]
        };
      }
    });

    if (isPlainObject(userConfig.output)) {
      merged.output = { ...merged.output, ...userConfig.output };
    }

    ['fileExtensions', 'excludePatterns', 'testFilePatterns'].forEach(key => {
      if (!Array.isArray(merged.global[key])) {
        merged.global[key] = DEFAULT_CONFIG.global[key];
      }
      merged.global[key] = merged.global[key].filter(item => typeof item === 'string');
    });

    return merged;
  }

  loadAnalyzers() {
    const analyzerDir = path.join(__dirname, 'analyzers');
    const analyzerFiles = fs.readdirSync(analyzerDir)
      .filter(file => file.endsWith('.js') && file !== 'base-analyzer.js')
      .map(file => file.replace('.js', ''));

    analyzerFiles.forEach(file => {
      try {
        const AnalyzerClass = require(`./analyzers/${file}`);
        const analyzerConfig = this.config.analyzers[file] || {};
        const globalConfig = this.config.global || {};
        const analyzer = new AnalyzerClass({
          ...analyzerConfig,
          globalConfig
        });
        if (analyzer.enabled !== false) {
          this.analyzers.push(analyzer);
        }
      } catch (error) {
        console.warn(`Warning: Could not load analyzer ${file}:`, error.message);
      }
    });
  }

  async analyze(targetPath) {
    const findings = [];
    const files = this.getFiles(targetPath);
    const maxFileSize = this.getMaxFileSize();
    const isDirectory = fs.statSync(targetPath).isDirectory();

    // Files that were found but not analyzed, with the reason. Callers can
    // report them; they are never silently dropped.
    this.skippedFiles = [];

    for (const file of files) {
      let content;

      try {
        const stats = fs.statSync(file);
        if (!stats.isFile()) continue;

        if (maxFileSize > 0 && stats.size > maxFileSize) {
          this.skippedFiles.push({ file, reason: `larger than ${maxFileSize} bytes` });
          continue;
        }

        content = fs.readFileSync(file, 'utf8');
      } catch (error) {
        this.skippedFiles.push({ file, reason: `could not be read (${error.code || error.message})` });
        continue;
      }

      const context = {
        relativePath: isDirectory ? path.relative(targetPath, file) : path.basename(file)
      };

      if (this.isParseable(file) && parseSource(content, file) === null) {
        this.skippedFiles.push({ file, reason: 'could not be parsed' });
        continue;
      }

      for (const analyzer of this.analyzers) {
        try {
          const results = analyzer.analyze(file, content, context);
          if (results && results.length > 0) {
            findings.push(...results);
          }
        } catch (error) {
          console.error(`Error in ${analyzer.name} analyzer:`, error);
        }
      }
    }

    return findings;
  }

  isParseable(file) {
    return this.config.global.fileExtensions.includes(path.extname(file));
  }

  getMaxFileSize() {
    const value = this.config.global.maxFileSize;
    return Number.isFinite(value) && value >= 0 ? value : DEFAULT_CONFIG.global.maxFileSize;
  }

  getFiles(targetPath) {
    const stats = fs.statSync(targetPath);

    if (stats.isFile()) {
      return [targetPath];
    }

    const extensions = this.config.global.fileExtensions
      .filter(ext => SAFE_EXTENSION.test(ext))
      .map(ext => ext.slice(1));

    if (extensions.length === 0) {
      return [];
    }

    // A brace group needs at least two alternatives to be expanded.
    const extensionPattern = extensions.length === 1
      ? extensions[0]
      : `{${[...new Set(extensions)].join(',')}}`;

    // The pattern is matched relative to the target directory (cwd), so
    // special characters in the target path itself (for example a folder
    // called "[id]") are not interpreted as glob syntax, and exclude
    // patterns only look at the part of the path inside the scanned tree.
    const matches = glob.sync(`**/*.${extensionPattern}`, {
      cwd: targetPath,
      ignore: this.config.global.excludePatterns,
      dot: true,  // Include dotfiles and dot-directories
      nodir: true,
      follow: false
    });

    let root = null;
    try {
      root = fs.realpathSync(targetPath);
    } catch (error) {
      root = null;
    }

    const files = [];
    for (const match of [...new Set(matches)].sort()) {
      const file = path.join(targetPath, match);

      // Never follow a symbolic link that points outside the scanned tree.
      if (root && !this.isInsideRoot(file, root)) continue;

      files.push(file);
    }

    return files;
  }

  isInsideRoot(file, root) {
    try {
      if (!fs.lstatSync(file).isSymbolicLink()) return true;

      const resolved = fs.realpathSync(file);
      const relative = path.relative(root, resolved);
      return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
    } catch (error) {
      return false;
    }
  }
}

module.exports = MCPSecurityLinter;
