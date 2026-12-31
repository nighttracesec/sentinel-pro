export interface CriticalComponent {
  name: string;
  riskMultiplier: number;
  matchedFiles: string[];
  matchedPatterns: string[];
  findingTypes: string[];
  findingCount: number;
}

export interface CriticalComponentReport {
  affected: CriticalComponent[];
  unaffected: string[];
  maxMultiplier: number;
  primaryTarget: string | null;
}

interface ASTPatterns {
  imports: string[];
  exports: string[];
  classes: string[];
  calls: string[];
}

const COMPONENT_PATTERNS: Array<{
  name: string;
  paths: RegExp[];
  riskMultiplier: number;
  ast: ASTPatterns;
}> = [
  {
    name: 'Authentication',
    paths: [
      /auth/i, /login/i, /signin/i, /signup/i, /register/i, /logout/i,
      /sso/i, /oauth/i, /oidc/i, /saml/i, /jwt/i, /session/i,
      /password/i, /credential/i, /token/i, /api.?key/i,
      /mfa/i, /2fa/i, /totp/i, /otp/i,
    ],
    riskMultiplier: 2.5,
    ast: {
      imports: ['passport', 'jsonwebtoken', 'bcrypt', 'next-auth', 'auth0', 'supertokens', 'lucia', 'iron-session', 'jose', 'openid-client'],
      exports: ['authenticate', 'authorize', 'signIn', 'signUp', 'login', 'logout', 'verifyToken', 'validateSession', 'refreshToken'],
      classes: ['AuthService', 'AuthProvider', 'AuthGuard', 'AuthenticationService', 'SessionManager', 'TokenService', 'LoginHandler'],
      calls: ['signIn', 'signUp', 'verifyToken', 'comparePassword', 'hashPassword', 'generateToken', 'validateJWT', 'authenticate', 'authorize'],
    },
  },
  {
    name: 'Authorization',
    paths: [
      /role/i, /permission/i, /acl/i, /rbac/i, /policy/i,
      /access.?control/i, /authorize/i, /privilege/i,
      /admin/i, /sudo/i, /root/i, /superuser/i,
    ],
    riskMultiplier: 2.5,
    ast: {
      imports: ['casl', 'accesscontrol', 'rbac', 'permissions', 'authorization'],
      exports: ['checkRole', 'hasPermission', 'authorize', 'requireAdmin', 'requireRole', 'enforcePolicy'],
      classes: ['RBACService', 'PermissionGuard', 'AccessController', 'RoleManager', 'PolicyEnforcer', 'AuthorizationService'],
      calls: ['hasPermission', 'checkRole', 'enforce', 'authorize', 'requireRole', 'requireAdmin', 'getRoles', 'getPermissions'],
    },
  },
  {
    name: 'Billing',
    paths: [
      /bill/i, /payment/i, /invoice/i, /pricing/i, /plan/i,
      /subscription/i, /stripe/i, /paypal/i, /checkout/i,
      /purchase/i, /transaction/i, /refund/i, /charge/i,
      /paddle/i, /revenue/i, /ledger/i,
    ],
    riskMultiplier: 2.0,
    ast: {
      imports: ['stripe', 'paypal', 'paddle', 'revenuecat', 'chargebee', 'recurly', 'lemonsqueezy'],
      exports: ['createCheckout', 'handleWebhook', 'processPayment', 'createSubscription', 'cancelSubscription', 'generateInvoice'],
      classes: ['BillingService', 'PaymentProcessor', 'SubscriptionManager', 'InvoiceService', 'CheckoutHandler', 'PricingService'],
      calls: ['stripe', 'createCheckout', 'processPayment', 'createSubscription', 'cancelSubscription', 'refundPayment', 'generateInvoice'],
    },
  },
  {
    name: 'Cryptography',
    paths: [
      /crypt/i, /encrypt/i, /decrypt/i, /cipher/i, /hash/i,
      /sign/i, /verify/i, /cert/i, /tls/i, /ssl/i,
      /hsm/i, /key.?pair/i, /pkcs/i, /x509/i,
    ],
    riskMultiplier: 2.5,
    ast: {
      imports: ['crypto', 'bcrypt', 'argon2', 'nacl', 'libsodium', 'openpgp', 'node-forge', 'tweetnacl'],
      exports: ['encrypt', 'decrypt', 'hash', 'verify', 'sign', 'generateKeyPair', 'createCipher'],
      classes: ['CryptoService', 'EncryptionManager', 'HashService', 'KeyManager', 'CipherService', 'SigningService'],
      calls: ['createCipher', 'createDecipher', 'hash', 'compare', 'sign', 'verify', 'generateKeyPair', 'publicEncrypt', 'privateDecrypt'],
    },
  },
  {
    name: 'Deployment & CI',
    paths: [
      /deploy/i, /release/i, /ci/i, /cd/i, /pipeline/i,
      /.github\/workflows/i, /.gitlab-ci/i, /jenkins/i,
      /docker/i, /kubernetes/i, /k8s/i, /helm/i,
      /terraform/i, /ansible/i, /pulumi/i,
      /Dockerfile/i, /docker-compose/i,
    ],
    riskMultiplier: 2.0,
    ast: {
      imports: ['@actions/core', 'dockerode', 'kubernetes', 'aws-sdk', '@google-cloud/deploy'],
      exports: ['deploy', 'release', 'rollback', 'provision', 'configure'],
      classes: ['DeploymentService', 'ReleaseManager', 'Provisioner', 'CIPipeline'],
      calls: ['execSync', 'spawn', 'docker', 'kubectl', 'helm', 'terraform'],
    },
  },
  {
    name: 'Secrets & Credentials',
    paths: [
      /secret/i, /credential/i, /\.env/i, /vault/i,
      /secrets?\./i, /keyring/i, /keystore/i,
      /password/i, /token/i, /api.?key/i,
    ],
    riskMultiplier: 2.5,
    ast: {
      imports: ['dotenv', 'env-cmd', 'vault', 'aws-sdk', '@kubernetes/client-node'],
      exports: ['getSecret', 'setSecret', 'rotateKey', 'fetchCredentials', 'resolveSecret'],
      classes: ['SecretManager', 'VaultService', 'CredentialProvider', 'KeyStore'],
      calls: ['process.env', 'getSecret', 'setSecret', 'rotateKey', 'readFileSync', 'writeFileSync'],
    },
  },
  {
    name: 'Database & Storage',
    paths: [
      /database/i, /db\b/i, /sql/i, /nosql/i, /mongo/i,
      /postgres/i, /mysql/i, /redis/i, /elastic/i,
      /s3/i, /blob/i, /bucket/i, /storage/i,
      /prisma/i, /typeorm/i, /sequelize/i, /query/i,
      /migration/i, /schema/i,
    ],
    riskMultiplier: 1.8,
    ast: {
      imports: ['prisma', 'typeorm', 'sequelize', 'mongoose', 'pg', 'mysql2', 'ioredis', 'redis', '@aws-sdk/client-s3', 'firebase', 'supabase'],
      exports: ['query', 'findMany', 'findUnique', 'create', 'update', 'delete', 'aggregate'],
      classes: ['DatabaseService', 'Repository', 'DataSource', 'EntityManager', 'MigrationRunner', 'SeedService'],
      calls: ['findMany', 'findUnique', 'create', 'update', 'delete', 'query', '$query', 'aggregateRaw', 'findRaw'],
    },
  },
  {
    name: 'Network & Communication',
    paths: [
      /network/i, /socket/i, /websocket/i, /proxy/i,
      /api\/.*route/i, /api\/.*endpoint/i, /rpc/i,
      /grpc/i, /http/i, /rest/i, /graphql/i,
      /middleware/i, /webhook/i, /callback/i,
    ],
    riskMultiplier: 1.5,
    ast: {
      imports: ['express', 'fastify', 'koa', 'hapi', 'socket.io', 'ws', 'grpc', 'graphql', 'apollo', 'trpc'],
      exports: ['createServer', 'listen', 'route', 'middleware', 'handleConnection'],
      classes: ['Server', 'Router', 'Middleware', 'WebSocketHandler', 'GraphQLResolver', 'RPCHandler'],
      calls: ['listen', 'get', 'post', 'put', 'delete', 'use', 'on', 'emit', 'send', 'write', 'end'],
    },
  },
  {
    name: 'File System',
    paths: [
      /fs[^a-z]/i, /filesystem/i, /file.?path/i, /upload/i,
      /download/i, /read.?file/i, /write.?file/i,
      /mkdir/i, /rmdir/i, /unlink/i, /chmod/i,
      /temp/i, /tmp/i,
    ],
    riskMultiplier: 1.5,
    ast: {
      imports: ['fs', 'fs-extra', 'graceful-fs', 'multer', 'busboy', 'sharp', 'archiver'],
      exports: ['readFile', 'writeFile', 'uploadFile', 'downloadFile', 'processFile'],
      classes: ['FileService', 'StorageManager', 'UploadHandler', 'FileProcessor'],
      calls: ['readFileSync', 'writeFileSync', 'readdir', 'mkdir', 'unlink', 'existsSync', 'createWriteStream', 'createReadStream'],
    },
  },
  {
    name: 'Process & Execution',
    paths: [
      /child.?process/i, /exec/i, /spawn/i, /fork/i,
      /shell/i, /bash/i, /sh\b/i, /cmd/i, /powershell/i,
      /eval/i, /vm\b/i, /worker.?thread/i,
    ],
    riskMultiplier: 2.0,
    ast: {
      imports: ['child_process', 'execa', 'shelljs', 'zx', 'vm', 'worker_threads'],
      exports: ['exec', 'execSync', 'spawn', 'run', 'execute', 'eval'],
      classes: ['ProcessManager', 'ShellService', 'CommandRunner', 'WorkerPool'],
      calls: ['exec', 'execSync', 'spawn', 'fork', 'eval', 'Function', 'execFile', 'execFileSync'],
    },
  },
  {
    name: 'Webhooks & Integrations',
    paths: [
      /webhook/i, /hook/i, /integration/i, /slack/i,
      /discord/i, /teams/i, /notif/i, /event.?bus/i,
      /pub.?sub/i, /queue/i, /rabbit/i, /kafka/i,
    ],
    riskMultiplier: 1.8,
    ast: {
      imports: ['@slack/web-api', 'discord.js', 'bull', 'bullmq', 'kafkajs', 'amqplib', 'mqtt'],
      exports: ['sendNotification', 'processWebhook', 'emitEvent', 'publish', 'subscribe'],
      classes: ['WebhookService', 'NotificationService', 'EventBus', 'QueueService', 'IntegrationService'],
      calls: ['send', 'emit', 'publish', 'subscribe', 'process', 'on', 'addJob', 'addWorker'],
    },
  },
  {
    name: 'External Dependencies',
    paths: [
      /package\.json/i, /package-lock\.json/i, /yarn\.lock/i,
      /pnpm-lock\.yaml/i, /go\.mod/i, /cargo\.toml/i,
      /requirements\.txt/i, /gemfile/i,
    ],
    riskMultiplier: 1.5,
    ast: {
      imports: [],
      exports: [],
      classes: [],
      calls: ['require', 'import'],
    },
  },
];

function scanCodeForPattern(code: string, patterns: ASTPatterns): string[] {
  const matches: string[] = [];
  const lines = code.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();

    if (patterns.imports.length > 0) {
      for (const imp of patterns.imports) {
        if (trimmed.includes(imp) && (trimmed.startsWith('import ') || trimmed.startsWith('from ') || trimmed.includes('require('))) {
          matches.push(`import:${imp}`);
        }
      }
    }

    if (patterns.exports.length > 0) {
      for (const exp of patterns.exports) {
        if (trimmed.includes(`export`) && trimmed.includes(exp)) {
          matches.push(`export:${exp}`);
        }
        if (trimmed.includes(`export default`) && trimmed.includes(exp)) {
          matches.push(`export:${exp}`);
        }
      }
    }

    if (patterns.classes.length > 0) {
      for (const cls of patterns.classes) {
        if (trimmed.includes(`class ${cls}`) || trimmed.includes(`class ${cls} `) || trimmed.includes(`extends ${cls}`) || trimmed.includes(`implements ${cls}`)) {
          matches.push(`class:${cls}`);
        }
      }
    }

    if (patterns.calls.length > 0) {
      for (const call of patterns.calls) {
        if (trimmed.includes(`${call}(`) || trimmed.includes(`${call} (`) || trimmed.includes(`.${call}(`)) {
          matches.push(`call:${call}`);
        }
      }
    }
  }

  return [...new Set(matches)];
}

export function classifyCriticalComponents(
  filenames: string[],
  findingTypes?: string[],
  codeContents?: Map<string, string>
): CriticalComponentReport {
  const affectedMap = new Map<string, CriticalComponent>();

  for (const component of COMPONENT_PATTERNS) {
    const matchedFiles: string[] = [];
    const matchedPatterns: string[] = [];
    const matchedCodeSignals: string[] = [];

    for (const filename of filenames) {
      for (const pattern of component.paths) {
        if (pattern.test(filename)) {
          matchedFiles.push(filename);
          matchedPatterns.push(pattern.source);
          break;
        }
      }

      if (codeContents) {
        const code = codeContents.get(filename);
        if (code) {
          const signals = scanCodeForPattern(code, component.ast);
          if (signals.length > 0) {
            if (!matchedFiles.includes(filename)) {
              matchedFiles.push(filename);
            }
            matchedCodeSignals.push(...signals);
          }
        }
      }
    }

    if (matchedFiles.length > 0 || matchedCodeSignals.length > 0) {
      const matchedFindingTypes = (findingTypes || []).filter(ft => {
        const lc = ft.toLowerCase();
        return component.paths.some(p => p.test(lc));
      });

      const allPatterns = [...matchedPatterns, ...matchedCodeSignals];
      const astBoost = matchedCodeSignals.length > 0 ? 1.3 : 1.0;

      affectedMap.set(component.name, {
        name: component.name,
        riskMultiplier: component.riskMultiplier * astBoost,
        matchedFiles: [...new Set(matchedFiles)],
        matchedPatterns: allPatterns,
        findingTypes: matchedFindingTypes,
        findingCount: matchedFindingTypes.length + matchedCodeSignals.length,
      });
    }
  }

  const affected = Array.from(affectedMap.values());

  const allNames = COMPONENT_PATTERNS.map(c => c.name);
  const affectedNames = new Set(affected.map(c => c.name));
  const unaffected = allNames.filter(n => !affectedNames.has(n));

  const maxMultiplier = affected.length > 0
    ? Math.max(...affected.map(c => c.riskMultiplier))
    : 1;

  const primaryTarget = affected.length > 0
    ? affected.reduce((a, b) =>
        (a.riskMultiplier * a.matchedFiles.length) > (b.riskMultiplier * b.matchedFiles.length) ? a : b
      ).name
    : null;

  return { affected, unaffected, maxMultiplier, primaryTarget };
}

export function computeCriticalRiskMultiplier(affected: CriticalComponent[]): number {
  if (affected.length === 0) return 1;

  let multiplier = 1;
  for (const c of affected) {
    multiplier *= c.riskMultiplier;
  }

  return Math.min(multiplier, 5);
}

export function computeComponentConcentration(affected: CriticalComponent[]): Array<{
  name: string;
  percentage: number;
  fileCount: number;
}> {
  const totalFiles = new Set(affected.flatMap(c => c.matchedFiles)).size;
  if (totalFiles === 0) return [];

  return affected.map(c => ({
    name: c.name,
    percentage: Math.round((c.matchedFiles.length / totalFiles) * 100),
    fileCount: c.matchedFiles.length,
  })).sort((a, b) => b.percentage - a.percentage);
}
