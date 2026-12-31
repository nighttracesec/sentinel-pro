#! /usr/bin/env node
"use strict";
var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const child_process_1 = require("child_process");
const readline_1 = require("readline");
const path_1 = __importDefault(require("path"));
const p = (s) => `\x1b[36m${s}\x1b[0m`;
const g = (s) => `\x1b[32m${s}\x1b[0m`;
const y = (s) => `\x1b[33m${s}\x1b[0m`;
const r = (s) => `\x1b[31m${s}\x1b[0m`;
const dim = (s) => `\x1b[2m${s}\x1b[0m`;
function getCwd() {
    const pkg = require('../package.json');
    return path_1.default.dirname(require.resolve('../package.json'));
}
function checkGH() {
    try {
        (0, child_process_1.execFileSync)('gh', ['--version'], { encoding: 'utf-8', timeout: 10000, stdio: 'pipe' });
        return true;
    }
    catch (_a) {
        return false;
    }
}
function checkAuth() {
    try {
        const out = (0, child_process_1.execFileSync)('gh', ['auth', 'status'], { encoding: 'utf-8', timeout: 15000, stdio: 'pipe' });
        const m = out.match(/account\s+(\S+)/i);
        return { ok: true, user: (m === null || m === void 0 ? void 0 : m[1]) || 'User' };
    }
    catch (_a) {
        return { ok: false };
    }
}
function doLogin() {
    return __awaiter(this, void 0, void 0, function* () {
        console.log(`\n${y('Opening GitHub authorization in your browser...')}\n`);
        const child = (0, child_process_1.spawn)('gh', ['auth', 'login', '-w', '-p', 'https', '--skip-ssh-key'], {
            stdio: ['pipe', 'inherit', 'inherit'],
            shell: false,
        });
        return new Promise((resolve) => {
            const rl = (0, readline_1.createInterface)({ input: process.stdin, output: process.stdout });
            child.on('exit', (code) => {
                rl.close();
                resolve(code === 0);
            });
        });
    });
}
function main() {
    return __awaiter(this, void 0, void 0, function* () {
        console.clear();
        const logo = `
${p('  ╔══════════════════════════════════════════════════════════╗')}
${p('  ║')}  ${g('███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     ')} ${p('║')}
${p('  ║')}  ${g('██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     ')} ${p('║')}
${p('  ║')}  ${g('███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     ')} ${p('║')}
${p('  ║')}  ${g('╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     ')} ${p('║')}
${p('  ║')}  ${g('███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗')} ${p('║')}
${p('  ║')}  ${g('╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝')} ${p('║')}
${p('  ║')}  ${dim('└──────────────────────────────────────────────────────────────┘')}  ${p('║')}
${p('  ║')}           ${y('LOCAL FORENSIC ORCHESTRATOR // v0.1-local')}              ${p('║')}
${p('  ╚══════════════════════════════════════════════════════════╝')}
`;
        process.stdout.write(logo);
        // 1. Check gh CLI
        console.log(`\n  ${dim('▸')} Checking prerequisites...`);
        if (!checkGH()) {
            console.error(`\n  ${r('✖')} GitHub CLI (gh) is not installed.`);
            console.error(`  ${dim('Install: https://cli.github.com/')}`);
            process.exit(1);
        }
        console.log(`  ${g('✔')} gh CLI detected`);
        // 2. Check auth
        const auth = checkAuth();
        if (!auth.ok) {
            console.log(`  ${y('⚠')} Not authenticated with GitHub.\n`);
            const ok = yield doLogin();
            if (!ok) {
                console.error(`\n  ${r('✖')} Authentication failed.`);
                process.exit(1);
            }
        }
        const finalAuth = checkAuth();
        console.log(`  ${g('✔')} Authenticated as ${finalAuth.user || 'User'}`);
        // 3. Build if needed
        const cwd = getCwd();
        const distDir = path_1.default.join(cwd, '.next');
        const needsBuild = !require('fs').existsSync(path_1.default.join(distDir, 'BUILD_ID'));
        if (needsBuild) {
            console.log(`\n  ${dim('▸')} Building application...`);
            try {
                (0, child_process_1.execSync)('npx next build', { cwd, stdio: 'inherit', timeout: 300000 });
            }
            catch (_a) {
                console.error(`\n  ${r('✖')} Build failed.`);
                process.exit(1);
            }
            console.log(`  ${g('✔')} Build complete`);
        }
        // 4. Start server
        const port = process.env.PORT || 3000;
        console.log(`\n  ${dim('▸')} Starting server on http://localhost:${port}...\n`);
        const server = (0, child_process_1.spawn)('npx', ['next', 'start', '-p', String(port)], {
            cwd,
            stdio: 'inherit',
            shell: true,
        });
        // Wait a moment then open browser
        yield new Promise(r => setTimeout(r, 3000));
        const openCmd = process.platform === 'win32' ? 'start' : 'open';
        try {
            (0, child_process_1.execFileSync)(openCmd, [`http://localhost:${port}`], { timeout: 5000, stdio: 'pipe' });
        }
        catch (_b) {
            // ignore
        }
        console.log(`\n  ${g('✔')} Sentinel running at ${p(`http://localhost:${port}`)}`);
        console.log(`  ${dim('Press Ctrl+C to stop')}\n`);
        server.on('exit', (code) => {
            process.exit(code !== null && code !== void 0 ? code : 0);
        });
    });
}
main().catch((e) => {
    console.error(e);
    process.exit(1);
});
