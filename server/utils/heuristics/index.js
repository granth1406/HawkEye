const config = require('./config');
const { analyzeFile, finalise, readZipEntries } = require('./fileHeuristics');
const { analyzeUrl } = require('./urlHeuristics');
const { combineVerdicts } = require('./combine');

module.exports = { config, analyzeFile, analyzeUrl, finalise, combineVerdicts, readZipEntries };
