#!/usr/bin/env node
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const distStart = path.join(root, 'dist', 'start.js');
const nextBin = path.join(root, 'node_modules', 'next', 'dist', 'bin', 'next');

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: 'inherit', cwd: root, shell: process.platform === 'win32', ...opts });
  if (r.status !== 0) process.exit(r.status ?? 1);
}

const args = process.argv.slice(2);
if (args[0] === '--help' || args[0] === '-h') {
  console.log(`Sentinel Pro\n\nUsage:\n  sentinel            Start local Sentinel Pro dashboard (builds if needed)\n  sentinel dev        Start Next.js dev server\n  sentinel build      Build production app\n  sentinel scan ...   Run Sentinel CLI (SAST) commands\n\nEnv:\n  PORT=3000           Dashboard port\n  SENTINEL_CLOUD_URL  Optional Cloud endpoint\n`);
  process.exit(0);
}

if (args[0] === 'scan' || args[0] === 'cli') {
  const cli = path.join(root, 'dist', 'cli', 'main.js');
  if (!fs.existsSync(cli)) {
    console.error('CLI not built. Run: npm run build:cli');
    process.exit(1);
  }
  const r = spawnSync(process.execPath, [cli, ...args.slice(1)], { stdio: 'inherit', cwd: process.cwd() });
  process.exit(r.status ?? 0);
}

if (args[0] === 'dev') {
  run(process.execPath, [nextBin, 'dev', '-p', process.env.PORT || '3000']);
  process.exit(0);
}

if (args[0] === 'build') {
  run(process.execPath, [nextBin, 'build']);
  process.exit(0);
}

if (!fs.existsSync(path.join(root, 'node_modules'))) {
  console.error('Dependencies missing. Run: npm install');
  process.exit(1);
}

if (fs.existsSync(distStart)) {
  const r = spawnSync(process.execPath, [distStart, ...args], { stdio: 'inherit', cwd: root });
  process.exit(r.status ?? 0);
}

if (!fs.existsSync(path.join(root, '.next', 'BUILD_ID'))) {
  console.log('Building Sentinel Pro (first run)...');
  run(process.execPath, [nextBin, 'build']);
}

run(process.execPath, [nextBin, 'start', '-p', process.env.PORT || '3000']);
