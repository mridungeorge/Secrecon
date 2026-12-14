// SAST bait for the benchmark: real code smells a SAST tool (Semgrep) should flag.
// Only exercised when semgrep is installed; otherwise the benchmark marks SAST "not run".
const { execSync } = require("node:child_process");
module.exports = function handle(req, res) {
  const name = req.query.name;
  eval("render_" + name);                     // code injection
  execSync("ls " + req.query.dir);            // command injection from user input
  res.end("ok");
};
