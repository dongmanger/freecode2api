// 设备指纹来源：环境变量 > 抓到的头文件 > 现场复算（自动探测 Electron 内置 Node 版本）
import fs from 'node:fs';
import path from 'node:path';
import { calculateMachineIdentity, encodeMachineIdentity, hardwareSnapshot } from './machine_identity.mjs';

const DEFAULT_EXE = process.env.RELAY_ELECTRON_EXE ||
  path.join(process.env.LOCALAPPDATA || '', 'Programs', 'freecode', 'freecode.exe');

/** 从 Electron 主程序里扫出内置 Node 版本（fingerprint 依赖 process.version） */
export async function detectElectronNodeVersion(exe = DEFAULT_EXE) {
  if (!exe || !fs.existsSync(exe)) return undefined;
  const rx = /node-v(\d+\.\d+\.\d+)/;
  const fd = fs.openSync(exe, 'r');
  try {
    const chunk = Buffer.allocUnsafe(8 << 20);
    let carry = Buffer.alloc(0);
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (!read) break;
      const data = Buffer.concat([carry, chunk.subarray(0, read)]);
      const match = rx.exec(data.toString('latin1'));
      if (match) return `v${match[1]}`;
      carry = data.subarray(Math.max(0, data.length - 64));
    }
  } finally {
    fs.closeSync(fd);
  }
  return undefined;
}

export async function resolveMachineIdentity({ file, nodeVersion, shell, cache = true } = {}) {
  if (process.env.RELAY_MACHINE_IDENTITY) return process.env.RELAY_MACHINE_IDENTITY.trim();
  if (file && fs.existsSync(file)) {
    const cached = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').trim();
    if (cached) return cached;
  }
  const version = nodeVersion || process.env.RELAY_NODE_VERSION || await detectElectronNodeVersion() || process.version;
  const identity = await calculateMachineIdentity({
    snapshotProvider: () => hardwareSnapshot({ nodeVersion: version, ...(shell ? { shell } : {}) }),
  });
  const header = encodeMachineIdentity(identity);
  if (file && cache) {
    try { fs.writeFileSync(file, header); } catch { /* ignore */ }
  }
  return header;
}
