// 校验 machine_identity.mjs 的复算结果是否与桌面端内存里的真实头一致
// 用法：node verify_identity.mjs --truth identity.json [--node-version v24.22.0 ...] [--shell cmd.exe]
import fs from 'node:fs';
import { calculateMachineIdentity, encodeMachineIdentity, hardwareSnapshot, stableJson } from './machine_identity.mjs';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : undefined; };
const all = (name) => args.flatMap((a, i) => (a === `--${name}` ? [args[i + 1]] : []));

const truthFile = opt('truth') || 'identity.json';
const truthRaw = JSON.parse(fs.readFileSync(truthFile, 'utf8').replace(/^\uFEFF/, ''));
const truth = Array.isArray(truthRaw) ? truthRaw[0] : truthRaw;
const truthHeader = truth.header ?? truth;
const truthPayload = typeof truthHeader === 'string'
  ? JSON.parse(Buffer.from(truthHeader, 'base64url').toString('utf8'))
  : truthHeader;

const nodeVersions = all('node-version').length ? all('node-version') : [process.version];
const shells = all('shell').length ? all('shell') : [undefined];

console.log('真值 fingerprint :', truthPayload.f);
console.log('真值 quality     :', truthPayload.q);
console.log('真值 components  :', JSON.stringify(truthPayload.c, null, 1));

let matched = false;
for (const nodeVersion of nodeVersions) {
  for (const shell of shells) {
    const identity = await calculateMachineIdentity({
      snapshotProvider: () => hardwareSnapshot({ nodeVersion, ...(shell !== undefined ? { shell } : {}) }),
    });
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const componentKeys = new Set([...Object.keys(truthPayload.c ?? {}), ...Object.keys(identity.components ?? {})]);
    const diffs = [];
    for (const key of componentKeys) {
      const t = truthPayload.c?.[key];
      const m = identity.components?.[key];
      if (!same(t, m)) diffs.push(`${key}: 真值=${JSON.stringify(t)} 复算=${JSON.stringify(m)}`);
    }
    const fpOk = identity.fingerprint === truthPayload.f;
    console.log('='.repeat(80));
    console.log(`nodeVersion=${nodeVersion} shell=${shell ?? '(env)'} -> quality=${identity.quality} fpMatch=${fpOk}`);
    if (diffs.length) console.log('  组件差异:\n   ' + diffs.join('\n   '));
    else console.log('  组件全部一致');
    if (fpOk) {
      matched = true;
      const header = encodeMachineIdentity(identity);
      console.log('  header 与真值一致:', header === (typeof truthHeader === 'string' ? truthHeader : ''));
      fs.writeFileSync('identity.recomputed.header', header);
    }
    if (process.env.DEBUG_SNAPSHOT) {
      console.log('  snapshot =', stableJson(identity.snapshot));
    }
  }
}
console.log('='.repeat(80));
console.log(matched ? 'MATCH：复算指纹与桌面端一致' : 'NO MATCH：需要调整 nodeVersion/shell 或直接用抓到的头');
process.exitCode = matched ? 0 : 1;
