'use strict';
const { LiteScanner } = require('C:/Users/sleyt/sentinel-cli/dist/core/lite/lite_scanner.js');
const s = new LiteScanner();
const java =
  'class T {\n  void run(String p) {\n    Runtime.getRuntime().exec(p);\n    String sql = "SELECT * FROM t WHERE id=" + p;\n    Cipher.getInstance("DES");\n    ProcessBuilder b = new ProcessBuilder("ls");\n  }\n}\n';
const out = s.scanFileContent('BenchmarkTest00001.java', java);
console.log('java findings:', out.findings.length, JSON.stringify(out.findings.map(f => ({ t: f.type, c: f.subcode, s: f.severity }))));
const js = 'const { exec } = require("child_process"); exec("ls");';
const out2 = s.scanFileContent('x.js', js);
console.log('js findings:', out2.findings.length, JSON.stringify(out2.findings.map(f => ({ t: f.type, c: f.subcode, s: f.severity }))));
