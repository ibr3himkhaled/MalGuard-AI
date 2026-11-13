// Benign: Node.js file processing utility
const fs = require('fs');
const path = require('path');

function processLogFiles(logDir, outputFile) {
  try {
    const files = fs.readdirSync(logDir);
    const logFiles = files.filter(f => f.endsWith('.log'));
    
    let totalLines = 0;
    let errorCount = 0;
    
    for (const file of logFiles) {
      const filePath = path.join(logDir, file);
      const content = fs.readFileSync(filePath, 'utf-8');
      const lines = content.split('\n');
      
      totalLines += lines.length;
      errorCount += lines.filter(l => l.includes('ERROR')).length;
    }
    
    const summary = {
      processedFiles: logFiles.length,
      totalLines,
      errorCount,
      timestamp: new Date().toISOString()
    };
    
    fs.writeFileSync(outputFile, JSON.stringify(summary, null, 2));
    console.log(`Processed ${logFiles.length} log files`);
    return summary;
  } catch (err) {
    console.error('Processing failed:', err.message);
    throw err;
  }
}

if (require.main === module) {
  const [,, logDir, outputFile] = process.argv;
  if (!logDir || !outputFile) {
    console.error('Usage: node process_logs.js <log_dir> <output_file>');
    process.exit(1);
  }
  processLogFiles(logDir, outputFile);
}

module.exports = { processLogFiles };