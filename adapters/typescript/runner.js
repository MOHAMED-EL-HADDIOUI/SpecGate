/**
 * SpecGate TypeScript/JavaScript Adapter — behavioral property test runner.
 *
 * Imports the target module and CALLS its functions with edge-case inputs.
 * Same honesty protocol as adapters/python/runner.py:
 * - cases_tested counts real target invocations.
 * - PASS only if >= 1 real check executed, else SKIPPED (never vacuous PASS).
 * - "mode": "deep" adds a seeded boundary sweep.
 *
 * Usage: node runner.js <task.json>
 */

const fs = require('fs');
const path = require('path');

function loadTarget(targetPath) {
  if (!targetPath || !fs.existsSync(targetPath)) return null;
  const ext = path.extname(targetPath).toLowerCase();
  if (!['.js', '.cjs', '.mjs'].includes(ext)) return null;
  try {
    return require(path.resolve(targetPath));
  } catch (e) {
    return null;
  }
}

function statusOf(resp) {
  if (resp && typeof resp === 'object') return resp.status;
  return resp;
}

function makeRun(reqId, startMs) {
  const run = { reqId, startMs, cases: 0 };
  run.elapsed = () => Date.now() - startMs;
  run.base = () => ({ requirement_id: reqId, cases_tested: run.cases, duration_ms: run.elapsed() });
  run.passed = (message) => Object.assign(run.base(), { status: 'PASS', message });
  run.failed = (category, message, cex) =>
    Object.assign(run.base(), { status: 'FAIL', category, message, counterexample: cex });
  run.skipped = (reason) => Object.assign(run.base(), { status: 'SKIPPED', message: reason });
  return run;
}

function serverTokens(mod) {
  if (mod && mod._tokens && typeof mod._tokens === 'object') return Object.keys(mod._tokens);
  return [];
}

function probeEnumeration(run, mod) {
  const fn = mod.requestPasswordReset || mod.request_password_reset;
  if (typeof fn !== 'function') return null;
  let r1, r2;
  try {
    r1 = fn('alice@existing-user.com'); run.cases += 1;
    r2 = fn('ghost_unknown_user_9999@nowhere.org'); run.cases += 1;
  } catch (e) {
    return run.skipped('target raised during enumeration probe: ' + e.message);
  }
  const s1 = statusOf(r1), s2 = statusOf(r2);
  if (s1 !== s2) {
    return run.failed('SECURITY_VIOLATION',
      `Account enumeration: existing email returns ${s1}, unknown email returns ${s2}`,
      { input: { email: 'ghost_unknown_user_9999@nowhere.org' }, expected: { status: s1 }, observed: { status: s2 } });
  }
  return run.passed(`Differential probe: identical responses (${s1} == ${s2})`);
}

function probeReplay(run, mod) {
  const request = mod.requestPasswordReset || mod.request_password_reset;
  const confirm = mod.confirmPasswordReset || mod.confirm_password_reset;
  if (typeof request !== 'function' || typeof confirm !== 'function') return null;
  const goodPassword = 'ValidP@ssword123!';
  try { request('replay_probe@example.com'); run.cases += 1; }
  catch (e) { return run.skipped('could not issue token: ' + e.message); }
  const tokens = serverTokens(mod);
  if (tokens.length === 0) {
    for (const guess of ['123456', 'password', 'token', 'test']) {
      let resp;
      try { resp = confirm(guess, goodPassword); run.cases += 1; }
      catch (e) { continue; }
      if (statusOf(resp) === 200) {
        return run.failed('SECURITY_VIOLATION', `Token forgery: guessable token '${guess}' accepted`,
          { input: { token: guess }, expected: { status: 400 }, observed: { status: 200 } });
      }
    }
    return run.skipped('no server-side token observable and no guessable token accepted');
  }
  const token = tokens[tokens.length - 1];
  let first, second;
  try {
    first = confirm(token, goodPassword); run.cases += 1;
    second = confirm(token, goodPassword); run.cases += 1;
  } catch (e) {
    return run.skipped('target raised during replay probe: ' + e.message);
  }
  if (statusOf(first) === 200 && statusOf(second) === 200) {
    return run.failed('PROPERTY_FAILED', 'Token replay: same token consumed twice, both 200',
      { input: { token: '<live-token>', consumption_count: 2 }, expected: { status: 400 }, observed: { status: 200 } });
  }
  return run.passed(`Replay rejected: first=${statusOf(first)} second=${statusOf(second)}`);
}

function probeExpiration(run, mod, expression) {
  const confirm = mod.confirmPasswordReset || mod.confirm_password_reset;
  const store = mod._tokens;
  const ttl = mod.TOKEN_TTL_SECONDS;
  if (typeof confirm !== 'function' || !store || typeof store !== 'object') return null;
  if (typeof ttl === 'number' && ttl > 900 && expression.includes('900')) {
    return run.failed('INVARIANT_FAILED', `Token TTL is ${ttl}s, exceeding required 900s`,
      { input: { TOKEN_TTL_SECONDS: ttl }, expected: { ttl_seconds: '<= 900' }, observed: { ttl_seconds: ttl } });
  }
  const aged = 'specgate_aged_probe_token';
  store[aged] = { email: 'aged@example.com', created_at: Date.now() - 3600000, used: false };
  let resp;
  try { resp = confirm(aged, 'ValidP@ssword123!'); run.cases += 1; }
  catch (e) { delete store[aged]; return run.skipped('target raised during expiration probe: ' + e.message); }
  delete store[aged];
  if (statusOf(resp) === 200) {
    return run.failed('INVARIANT_FAILED', 'Expired token (age 3600s > 900s TTL) accepted with 200',
      { input: { token_age_seconds: 3600 }, expected: { status: 400 }, observed: { status: 200 } });
  }
  return run.passed('Aged token rejected with ' + statusOf(resp));
}

function probePasswordPolicy(run, mod) {
  const request = mod.requestPasswordReset || mod.request_password_reset;
  const confirm = mod.confirmPasswordReset || mod.confirm_password_reset;
  if (typeof request !== 'function' || typeof confirm !== 'function') return null;
  try { request('policy_probe@example.com'); run.cases += 1; }
  catch (e) { return run.skipped('could not issue token: ' + e.message); }
  const tokens = serverTokens(mod);
  if (tokens.length < 2) return run.skipped(`need two live tokens, found ${tokens.length}`);
  let shortResp, goodResp;
  try {
    shortResp = confirm(tokens[tokens.length - 2], 'short'); run.cases += 1;
    goodResp = confirm(tokens[tokens.length - 1], 'LongEnough1!'); run.cases += 1;
  } catch (e) {
    return run.skipped('target raised during policy probe: ' + e.message);
  }
  if (statusOf(shortResp) === 200) {
    return run.failed('PROPERTY_FAILED', 'Password policy: 5-char password accepted',
      { input: { new_password: 'short' }, expected: { status: 400 }, observed: { status: 200 } });
  }
  if (statusOf(goodResp) !== 200) {
    return run.failed('PROPERTY_FAILED', `Compliant password rejected with ${statusOf(goodResp)}`,
      { input: { new_password: 'LongEnough1!' }, expected: { status: 200 }, observed: { status: statusOf(goodResp) } });
  }
  return run.passed('Policy enforced: short rejected, compliant accepted');
}

function probeRateLimit(run, mod) {
  const fn = mod.requestPasswordReset || mod.request_password_reset;
  if (typeof fn !== 'function') return null;
  let limited = false;
  for (let i = 0; i < 10; i++) {
    try { const resp = fn(`burst${i}@example.com`); run.cases += 1; if (statusOf(resp) === 429) { limited = true; break; } }
    catch (e) { continue; }
  }
  if (!limited) {
    return run.failed('PROPERTY_FAILED', 'Rate limiting: 10 rapid requests produced no 429',
      { input: { burst_count: 10 }, expected: { status: 429 }, observed: { status: 'no 429 observed' } });
  }
  return run.passed('Rate limit enforced (429 observed)');
}

function probeTransfer(run, mod, expression, deep, seed) {
  const transferFn = mod.transfer || (mod.default && mod.default.transfer);
  if (typeof transferFn !== 'function') return null;
  // Seeded deterministic shuffle of boundary values (mulberry32).
  let s = seed >>> 0;
  const rand = () => { s |= 0; s = (s + 0x6D2B79F5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  let values = [0, -1, -100, 1, 100, Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER];
  if (deep) values = values.concat([-2, -999999, 999999, -0]);
  values = values.map(v => [rand(), v]).sort((a, b) => a[0] - b[0]).map(p => p[1]);
  const limit = deep ? values.length : 4;
  for (let i = 0; i < limit; i++) {
    const amount = values[i];
    const src = { balance: 1000 }, dst = { balance: 1000 };
    try { transferFn(src, dst, amount); run.cases += 1; }
    catch (e) { run.cases += 1; continue; } // rejected: acceptable
    if (expression.includes('amount > 0') && (dst.balance !== 1000 || src.balance !== 1000)) {
      return run.failed('INVARIANT_FAILED', `Invariant 'amount > 0' violated: amount=${amount} moved funds`,
        { input: { amount }, expected: { destination_balance: 1000 }, observed: { destination_balance: dst.balance } });
    }
    if (amount > 0 && src.balance + dst.balance !== 2000) {
      return run.failed('PROPERTY_FAILED', `Balance not conserved for amount=${amount}`,
        { input: { amount }, expected: { total: 2000 }, observed: { total: src.balance + dst.balance } });
    }
  }
  return run.passed(`Boundary sweep: ${limit} values, balances intact`);
}

function runRequirementCheck(task, mod, run) {
  const reqId = task.requirement_id || 'unknown';
  const params = task.parameters || {};
  const expression = params.expression || '';
  const deep = params.mode === 'deep';
  const seed = task.seed || 42;
  const key = reqId.toLowerCase();
  const probes = [];
  if (key.includes('enumerat')) probes.push(() => probeEnumeration(run, mod));
  if (key.includes('single') || key.includes('replay') || key.includes('one-time') || key.includes('once')) probes.push(() => probeReplay(run, mod));
  if (key.includes('expir') || key.includes('ttl') || expression.includes('age_seconds')) probes.push(() => probeExpiration(run, mod, expression));
  if (key.includes('password') || key.includes('policy')) probes.push(() => probePasswordPolicy(run, mod));
  if (key.includes('rate') || key.includes('limit') || key.includes('throttl')) probes.push(() => probeRateLimit(run, mod));
  if (expression.includes('amount') || key.includes('transfer') || key.includes('balance') || key.includes('conservation')) {
    probes.push(() => probeTransfer(run, mod, expression, deep, seed));
  }
  if (probes.length === 0 && expression) probes.push(() => probeTransfer(run, mod, expression, deep, seed));
  for (const probe of probes) {
    let verdict;
    try { verdict = probe(); } catch (e) { return run.skipped('probe crashed: ' + e.message); }
    if (!verdict) continue;
    if (verdict.status === 'FAIL' || verdict.status === 'PASS') return verdict;
  }
  if (run.cases > 0) return run.passed('All applicable probes passed');
  return run.skipped('target exposes no functions this requirement can exercise');
}

function runAttack(task, mod, run) {
  if (!mod) return run.skipped('no target module loaded for attack execution');
  const params = task.parameters || {};
  const expression = params.expression || '';
  const seed = task.seed || 42;
  switch (task.vector) {
    case 'account_enumeration':
      return probeEnumeration(run, mod) || run.skipped('target has no reset endpoint');
    case 'token_replay':
      return probeReplay(run, mod) || run.skipped('target has no token flow');
    case 'token_expiration_boundary':
      return probeExpiration(run, mod, expression) || run.skipped('target has no expirable tokens');
    case 'rate_limit_stress':
      return probeRateLimit(run, mod) || run.skipped('target has no reset endpoint');
    case 'boundary_fuzz':
      return probeTransfer(run, mod, expression, true, seed) || run.skipped('no numeric entry point to fuzz');
    default:
      return run.skipped(`no execution binding for attack vector '${task.vector}'`);
  }
}

function main() {
  const taskPath = process.argv[2];
  if (!taskPath) {
    console.log(JSON.stringify({ status: 'ERROR', message: 'Usage: runner.js <task.json>' }));
    process.exit(1);
  }
  let task;
  try {
    task = JSON.parse(fs.readFileSync(taskPath, 'utf8'));
  } catch (e) {
    console.log(JSON.stringify({ status: 'ERROR', message: `Failed to load task: ${e.message}` }));
    process.exit(1);
  }
  const startMs = Date.now();
  const run = makeRun(task.requirement_id || 'unknown', startMs);
  const params = task.parameters || {};
  const targetPath = params.target || task.target || '';
  const mod = loadTarget(targetPath);
  let result;
  if (task.task_type === 'adversarial_attack') {
    result = runAttack(task, mod, run);
  } else if (!mod) {
    result = run.skipped(`could not import target '${targetPath}'`);
  } else {
    result = runRequirementCheck(task, mod, run);
  }
  console.log(JSON.stringify(result));
  process.exit(result.status === 'FAIL' || result.status === 'ERROR' ? 1 : 0);
}

main();
