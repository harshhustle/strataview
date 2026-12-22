/**
 * Service-wide controls the threat model asks about: rate limiting and audit logging.
 *
 * Finding one proves it exists, not that it covers everything, so `coverage` is "all" only where the code applies it
 * globally. Finding none proves nothing (a gateway or another team may do it): that is "Unknown", never false. Only a
 * person or an agent says false. Libraries that mostly throttle outgoing work (Guava RateLimiter, x/time/rate,
 * resilience4j) are left out on purpose.
 */
import path from 'node:path';
import { Ctx, read, walkFiles } from './common.ts';

interface Pattern { library: string; files: RegExp; use: RegExp; all?: RegExp }
const JS = /\.(m|c)?[jt]sx?$/, JAVA = /\.(java|kt)$/, PY = /\.py$/, GO = /\.go$/, CS = /\.cs$/;

const RATE: Pattern[] = [
  { library: 'Sentinel gateway rules', files: JAVA, use: /new\s+GatewayFlowRule\s*\(/ },
  { library: 'Spring Cloud Gateway RequestRateLimiter', files: /\.(java|kt|ya?ml|properties)$/, use: /\bRequestRateLimiter\b|\brequestRateLimiter\s*\(/, all: /default-filters:\s*(?:\r?\n\s*-[^\n]*)*?\r?\n\s*-\s*(?:name:\s*)?RequestRateLimiter/ },
  { library: 'Bucket4j', files: JAVA, use: /\bBucket4j\b\s*\.|\bBucket\.builder\s*\(/ },
  { library: 'express-rate-limit', files: JS, use: /(?:from\s+|require\(\s*)['"]express-rate-limit['"]/, all: /\.use\(\s*(?:rateLimit|rateLimiter|limiter|\w*[lL]imiter)\s*(?:\(|\))/ },
  { library: 'rate-limiter-flexible', files: JS, use: /(?:from\s+|require\(\s*)['"]rate-limiter-flexible['"]/ },
  { library: '@fastify/rate-limit', files: JS, use: /['"](?:@fastify\/rate-limit|fastify-rate-limit)['"]/, all: /\.register\(\s*(?:rateLimit|fastifyRateLimit|require\(\s*['"]@fastify\/rate-limit['"]\s*\)|import\(\s*['"]@fastify\/rate-limit['"]\s*\))(?![^)]*global\s*:\s*false)/ },
  { library: '@nestjs/throttler', files: JS, use: /['"]@nestjs\/throttler['"]/, all: /APP_GUARD[\s\S]{0,80}ThrottlerGuard/ },
  { library: 'koa-ratelimit', files: JS, use: /(?:from\s+|require\(\s*)['"]koa-ratelimit['"]/, all: /\.use\(\s*rate[lL]imit\s*\(/ },
  { library: 'Flask-Limiter', files: PY, use: /^\s*(?:from|import)\s+flask_limiter\b/m, all: /\bLimiter\([^)]*(?:\([^)]*\)[^)]*)*default_limits\s*=/ },
  { library: 'SlowAPI', files: PY, use: /^\s*(?:from|import)\s+slowapi\b/m, all: /\bLimiter\([^)]*(?:\([^)]*\)[^)]*)*default_limits\s*=/ },
  { library: 'django-ratelimit', files: PY, use: /^\s*(?:from|import)\s+(?:django_)?ratelimit\b/m },
  { library: 'Django REST framework throttling', files: PY, use: /DEFAULT_THROTTLE_CLASSES|^\s*throttle_classes\s*=/m, all: /DEFAULT_THROTTLE_CLASSES['"]?\s*[:=]\s*[([]\s*['"]/ },
  { library: 'httprate', files: GO, use: /"github\.com\/go-chi\/httprate"/, all: /\.Use\(\s*httprate\./ },
  { library: 'tollbooth', files: GO, use: /"github\.com\/didip\/tollbooth/ },
  { library: 'ulule/limiter', files: GO, use: /"github\.com\/ulule\/limiter/ },
  { library: 'ASP.NET Core rate limiting', files: CS, use: /\.(?:AddRateLimiter|UseRateLimiter|UseIpRateLimiting|UseClientRateLimiting)\s*\(/, all: /\bGlobalLimiter\s*=|\.UseIpRateLimiting\s*\(/ },
  { library: 'nginx limit_req', files: /\.conf(\.template)?$/, use: /^\s*limit_req\s+zone=/m },
];
const AUDIT: Pattern[] = [
  { library: 'Spring Boot audit events', files: JAVA, use: /new\s+Audit(?:Application)?Event\s*\(|implements\s+AuditEventRepository\b/ },
  { library: 'Hibernate Envers', files: JAVA, use: /^\s*@Audited\b/m },
  { library: 'Spring Data auditing', files: JAVA, use: /^\s*@(?:EnableJpaAuditing|EnableMongoAuditing|LastModifiedBy)\b/m },
  { library: 'django-auditlog', files: PY, use: /\bauditlog\.register\s*\(/ },
  { library: 'django-simple-history', files: PY, use: /\bHistoricalRecords\s*\(/ },
  { library: 'Audit.NET', files: CS, use: /\bAuditScope\.(?:Create|Log)/ },
  { library: 'audit log calls', files: /\.(java|kt|(m|c)?[jt]sx?|py|go|cs)$/, use: /\b\w*[aA]udit(?:Log|Logger|Service|Trail|Writer|Repository|_log|_logger|_service|_trail)?\w*\s*\.\s*(?:log|info|record|write|create|save|insert|emit|track|append|publish|Log|Record|Write|Create|Save|Emit|Track|Append)\w*\s*\(|\b(?:log|record|write|emit|create|save|send|publish)_?[aA]udit\w*\s*\(/ },
];

const TEST = /(^|\/)(tests?|specs?|__tests__|__mocks__|testdata|static|public|assets)(\/|$)|\.(test|spec)\.|_test\.go$|(^|\/)test_[^/]*\.py$|Tests?\.(java|kt|cs)$|\.min\.js$/i;
/** Blanks comments, keeping line numbers, so commented-out code is not taken as a control. */
const uncomment = (s: string, f: string) => {
  const blank = (x: string) => x.replace(/[^\n]/g, ' ');
  return PY.test(f) || /\.(ya?ml|conf|properties|template)$/.test(f) ? s.replace(/^\s*#.*$/gm, blank) : s.replace(/\/\*[\s\S]*?\*\//g, blank).replace(/^\s*\/\/.*$/gm, blank);
};

export function scanControls(ctx: Ctx, services: any[]) {
  const dirs = services.map((s) => path.resolve(ctx.root, s.repo_path ?? '.'));
  services.forEach((s, i) => {
    const others = new Set(dirs.filter((d) => d !== dirs[i]));
    const files = walkFiles(dirs[i], (f) => /\.(java|kt|(m|c)?[jt]sx?|py|go|cs|ya?ml|properties|conf|template)$/.test(f) && !TEST.test(path.relative(dirs[i], f).split(path.sep).join('/')), (d) => others.has(d));
    const best: Record<string, any> = {};
    for (const f of files) {
      let text: string | null = null;
      for (const [field, list] of [['rate_limiting', RATE], ['audit_logging', AUDIT]] as const) {
        if (best[field]?.coverage === 'all') continue;
        for (const p of list) {
          if (!p.files.test(f)) continue;
          text ??= uncomment(read(f), f);
          const use = p.use.exec(text);
          if (!use) continue;
          const all = p.all?.exec(text) ?? null;
          if (best[field] && !all) continue;
          const at = (all ?? use).index + ((all ?? use)[0].match(/^\s*/)?.[0].length ?? 0);
          const line = text.slice(0, at).split('\n').length;
          best[field] = { detected: true, coverage: all ? 'all' : 'Unknown', library: p.library, source: 'parser', citations: [ctx.citeLine(f, line, text.split('\n')[line - 1].trim().slice(0, 200))] };
        }
      }
    }
    // Always written, so a control removed from the code also leaves the model.
    for (const field of ['rate_limiting', 'audit_logging']) s[field] = best[field] ?? { detected: 'Unknown', coverage: 'Unknown', source: 'parser' };
  });
}
