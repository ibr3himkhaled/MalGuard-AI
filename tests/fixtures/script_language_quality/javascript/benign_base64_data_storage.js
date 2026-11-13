// Benign: Base64 used for legitimate data storage (not execution)
const fs = require('fs');

class ConfigManager {
  constructor(configPath) {
    this.configPath = configPath;
    this.config = this.load();
  }

  load() {
    try {
      const data = fs.readFileSync(this.configPath, 'utf-8');
      // Base64 encoded JSON for obfuscation of sensitive config (not malicious)
      const json = Buffer.from(data, 'base64').toString('utf-8');
      return JSON.parse(json);
    } catch {
      return {};
    }
  }

  save() {
    const json = JSON.stringify(this.config);
    const encoded = Buffer.from(json).toString('base64');
    fs.writeFileSync(this.configPath, encoded);
  }

  get(key) {
    return this.config[key];
  }

  set(key, value) {
    this.config[key] = value;
    this.save();
  }
}

module.exports = { ConfigManager };