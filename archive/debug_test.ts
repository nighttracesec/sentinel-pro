/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
const { analyze } = require('./src/lib/scanner/go_inspector');

function testCase(desc: string, code: string) {
  process.stderr.write('Test: ' + desc + '\n');
  try {
    const before = Date.now();
    const f = analyze(code, 'test.go');
    const elapsed = Date.now() - before;
    process.stderr.write('  [' + elapsed + 'ms] findings: ' + JSON.stringify(f.map((x: any) => x.type + ':' + x.severity)) + '\n');
  } catch(e: any) {
    process.stderr.write('  error: ' + (e.message || e).slice(0, 200) + '\n');
  }
}

// The original hang tests
testCase('index expression hang', [
  'package main',
  'import "os/exec"',
  'func run(args []string) {',
  '    cmd := exec.Command(args[0], args[1:]...)',
  '    cmd.Run()',
  '}'
].join('\n'));

testCase('ellipsis ident hang', [
  'package main',
  'import "fmt"',
  'func run() {',
  '    args := []string{"a"}',
  '    fmt.Println(args...)',
  '}'
].join('\n'));

// All previous tests
testCase('simple index', [
  'package main',
  'import "os/exec"',
  'func run() {',
  '    exec.Command("bash", "-c")',
  '}'
].join('\n'));

testCase('with param', [
  'package main',
  'import "os/exec"',
  'func run(cmd string) {',
  '    exec.Command("bash", "-c", cmd)',
  '}'
].join('\n'));

testCase('slice expr', [
  'package main',
  'import "os/exec"',
  'func run() {',
  '    args := []string{"bash", "-c", "echo"}',
  '    cmd := exec.Command(args[0], args[1:2])',
  '    cmd.Run()',
  '}'
].join('\n'));

testCase('string concat', [
  'package main',
  'import "os/exec"',
  'func run() {',
  '    cmd := exec.Command("bash", "-c", "some" + "thing")',
  '    cmd.Run()',
  '}'
].join('\n'));

process.stderr.write('ALL DONE\n');
