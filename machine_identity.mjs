// freecode 设备指纹（x-freecode-machine-identity）复算 —— 与 runtime.mjs 的实现逐行对齐
//
//   fingerprint = sha256("freecode:machine-fingerprint:v1\0" + stableJson(snapshot))   (base64url)
//   components  = { os_machine, hardware_uuid, hardware_serial, hostname, system_shape, mac[] }
//   header      = base64url(JSON({ v:1, f:fingerprint, q:quality, c:components }))
//
// 注意：snapshot.runtime.nodeVersion / shell 会进 fingerprint，必须和桌面端（Electron 内置 Node）一致，
//       用 RELAY_NODE_VERSION / RELAY_SHELL 覆盖，或用 --identity-file 直接给出抓到的头。

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { arch, cpus, hostname, networkInterfaces, platform, release, totalmem, type as osType } from 'node:os';
import { basename, win32 } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const MACHINE_IDENTITY_VERSION = 1;
const MAX_MAC_ADDRESSES = 8;
const GENERIC_HARDWARE_UUIDS = ['03000200040005000006000700080009', '00020003000400050006000700080009', '123456781234567890abcddeefaabbcc'];
const HASH_PATTERN = /^[A-Za-z0-9_-]{43}$/;

const isHardwareText = (v) => typeof v === 'string';

function cleanSignal(value) {
  const result = isHardwareText(value) ? value.trim().replace(/\s+/g, ' ') : '';
  if (!result || /^(unknown|none|null|default string|to be filled by o\.e\.m\.?|not specified|not applicable|n\/a|system serial number|system product name|0+)$/i.test(result)) return '';
  return result;
}

function hardwareUuid(value) {
  const hex = value.replace(/-/g, '').toLowerCase();
  if (/^([\da-f]{2})\1{15}$/.test(hex)) return '';
  return GENERIC_HARDWARE_UUIDS.includes(hex) ? '' : value;
}

function validMac(value) {
  return typeof value === 'string' && !/^00(?::00){5}$/.test(value) && /^[\da-f]{2}(?::[\da-f]{2}){5}$/i.test(value);
}

function number4(value) {
  const result = Number(value);
  return Number.isSafeInteger(result) && result >= 0 ? result : 0;
}

function memoryBucket(bytes) {
  return Math.max(1, 2 ** Math.round(Math.log2(Math.max(1, bytes / 2 ** 30))));
}

function cpuManufacturer(model = '') {
  return /apple/i.test(model) ? 'Apple Inc.' : /intel/i.test(model) ? 'Intel' : /amd/i.test(model) ? 'AMD' : '';
}

export function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function compactObject(value) {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => (Array.isArray(item) ? item.length > 0 : Boolean(item))));
}

const sha256 = (value) => createHash('sha256').update(value).digest('base64url');

function componentHash(type, value) {
  if (!value || value === '{}') return undefined;
  return sha256(`freecode:machine-component:v${MACHINE_IDENTITY_VERSION}:${type}\0${value}`);
}

export function normalizeSnapshot(input = {}) {
  const text = (value) => cleanSignal(value);
  const stringList = (values) => [...new Set((Array.isArray(values) ? values : []).map(text).filter(Boolean))].sort();
  return {
    machineId: text(input.machineId),
    system: {
      manufacturer: text(input.system?.manufacturer),
      model: text(input.system?.model),
      serial: text(input.system?.serial),
      uuid: hardwareUuid(text(input.system?.uuid)),
    },
    cpu: {
      manufacturer: text(input.cpu?.manufacturer),
      brand: text(input.cpu?.brand),
      cores: number4(input.cpu?.cores),
      physicalCores: number4(input.cpu?.physicalCores),
    },
    os: {
      platform: text(input.os?.platform),
      distro: text(input.os?.distro),
      arch: text(input.os?.arch),
      hostname: text(input.os?.hostname),
    },
    runtime: {
      nodeVersion: text(input.runtime?.nodeVersion),
      platform: text(input.runtime?.platform),
      arch: text(input.runtime?.arch),
      shell: text(input.runtime?.shell),
      cpuCount: number4(input.runtime?.cpuCount),
      memoryBucketGiB: number4(input.runtime?.memoryBucketGiB),
    },
    network: {
      macAddresses: stringList(input.network?.macAddresses),
      interfaceCount: number4(input.network?.interfaceCount),
    },
  };
}

function envValue(environment, name) {
  if (!environment) return '';
  const direct = environment[name];
  if (isHardwareText(direct) && direct.trim()) return direct.trim();
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(environment)) {
    if (key.toLowerCase() === lower && isHardwareText(value) && value.trim()) return value.trim();
  }
  return '';
}

function windowsToolPath(environment = process.env, ...segments) {
  const candidates = [envValue(environment, 'SystemRoot'), envValue(environment, 'WINDIR')];
  const systemRoot = candidates.find((value) => isHardwareText(value) && /^[A-Za-z]:[\\/]/.test(value)) || 'C:\\Windows';
  return win32.join(systemRoot, ...segments);
}

const WINDOWS_GUID_PATTERN = /^(?:\{[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\}|[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12})$/i;
const WINDOWS_REG_MACHINE_GUID_ROW = /^[ \t]*MachineGuid[ \t]+REG_(?:SZ|EXPAND_SZ)[ \t]+(\{[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\}|[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12})[ \t]*$/i;

function windowsMachineGuid(value) {
  if (!isHardwareText(value)) return '';
  const trimmed = value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
  if (!WINDOWS_GUID_PATTERN.test(trimmed)) return '';
  const unbraced = trimmed.startsWith('{') && trimmed.endsWith('}') ? trimmed.slice(1, -1) : trimmed;
  return hardwareUuid(unbraced) ? trimmed : '';
}

function parseRegMachineGuid(stdout) {
  const matches = [];
  for (const line of String(stdout ?? '').split(/\r?\n/)) {
    const firstField = line.match(/^[ \t]*([^\s]+)/);
    if (!firstField || firstField[1].toLowerCase() !== 'machineguid') continue;
    const row = line.match(WINDOWS_REG_MACHINE_GUID_ROW);
    if (!row) return '';
    const guid = windowsMachineGuid(row[1]);
    if (!guid) return '';
    matches.push(guid);
  }
  return matches.length === 1 ? matches[0] : '';
}

function commandOptions(runtimePlatform = platform()) {
  return { encoding: 'utf8', timeout: runtimePlatform === 'win32' ? 15e3 : 4e3, maxBuffer: 1024 * 1024, windowsHide: true };
}

async function windowsHardware(empty = { machineId: '', system: { manufacturer: '', model: '', serial: '', uuid: '' }, cpu: { manufacturer: '', brand: '', cores: 0, physicalCores: 0 }, os: { distro: '' } },
  { execFileImpl = execFileAsync, environment = process.env } = {}) {
  const regExe = windowsToolPath(environment, 'System32', 'reg.exe');
  const powershellExe = windowsToolPath(environment, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const regOptions = { ...commandOptions('win32'), timeout: 4e3 };
  const registryFallbackOptions = { ...commandOptions('win32'), timeout: 1e4 };
  const cimOptions = commandOptions('win32');

  const machinePromise = execFileImpl(regExe, ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], regOptions)
    .then(({ stdout }) => parseRegMachineGuid(stdout))
    .catch(() => '')
    .then((guid) => {
      if (guid) return guid;
      return execFileImpl(powershellExe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
        "$k=Get-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -ErrorAction SilentlyContinue;if($k){try{$t=$k.GetValueKind('MachineGuid');if($t -eq [Microsoft.Win32.RegistryValueKind]::String -or $t -eq [Microsoft.Win32.RegistryValueKind]::ExpandString){$v=$k.GetValue('MachineGuid',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);if($v -is [string]){$v}}}catch{}}"],
      registryFallbackOptions)
        .then(({ stdout }) => windowsMachineGuid(String(stdout ?? '')))
        .catch(() => '');
    });

  const systemPromise = execFileImpl(powershellExe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
    '$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue;$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue;$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue;$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1;[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores}|ConvertTo-Json -Compress'],
  cimOptions)
    .then(({ stdout }) => {
      const parsed = JSON.parse(stdout);
      return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    })
    .catch(() => ({}));

  const [machine, system] = await Promise.all([machinePromise, systemPromise]);
  return {
    ...empty,
    machineId: machine,
    system: { manufacturer: system.Manufacturer, model: system.Model, serial: system.Serial, uuid: system.Uuid },
    cpu: { manufacturer: system.CpuManufacturer, brand: system.CpuBrand, cores: number4(system.Cores), physicalCores: number4(system.PhysicalCores) },
    os: { distro: `Windows ${release()}` },
  };
}

async function platformHardware(runtimePlatform) {
  const empty = { machineId: '', system: { manufacturer: '', model: '', serial: '', uuid: '' }, cpu: { manufacturer: '', brand: '', cores: 0, physicalCores: 0 }, os: { distro: '' } };
  try {
    if (runtimePlatform === 'win32') return await windowsHardware(empty);
  } catch { /* fall through */ }
  return empty;
}

export async function hardwareSnapshot({ nodeVersion = process.version, shell = basename(process.env.SHELL || process.env.ComSpec || '') } = {}) {
  const runtimePlatform = platform();
  const processorList = cpus();
  const platformInfo = await platformHardware(runtimePlatform);
  const interfaces = networkInterfaces();
  const macAddresses = Object.values(interfaces).flat()
    .filter((entry) => entry && !entry.internal && validMac(entry.mac))
    .map((entry) => entry.mac.toLowerCase())
    .sort();
  return {
    machineId: platformInfo.machineId,
    system: platformInfo.system,
    cpu: {
      manufacturer: platformInfo.cpu.manufacturer || cpuManufacturer(processorList[0]?.model),
      brand: platformInfo.cpu.brand || processorList[0]?.model || '',
      cores: platformInfo.cpu.cores || processorList.length,
      physicalCores: platformInfo.cpu.physicalCores || processorList.length,
    },
    os: {
      platform: runtimePlatform,
      distro: platformInfo.os.distro || `${osType()} ${release()}`,
      arch: arch(),
      hostname: hostname(),
    },
    runtime: {
      nodeVersion,
      platform: process.platform,
      arch: process.arch,
      shell,
      cpuCount: processorList.length,
      memoryBucketGiB: memoryBucket(totalmem()),
    },
    network: { macAddresses, interfaceCount: Object.keys(interfaces).length },
  };
}

export async function calculateMachineIdentity({ snapshotProvider = hardwareSnapshot } = {}) {
  const snapshot = normalizeSnapshot(await snapshotProvider());
  const strong = [snapshot.machineId, snapshot.system.uuid].filter(Boolean);
  const quality = strong.length > 0 ? 'strong' : snapshot.network.macAddresses.length > 0 ? 'medium' : 'weak';
  const hardwareProfile = 'system_shape';
  const components = compactObject({
    os_machine: componentHash('os_machine', snapshot.machineId),
    hardware_uuid: componentHash('hardware_uuid', snapshot.system.uuid),
    hardware_serial: componentHash('hardware_serial', snapshot.system.serial),
    hostname: componentHash('hostname', snapshot.os.hostname),
    [hardwareProfile]: componentHash(hardwareProfile, stableJson({
      manufacturer: snapshot.system.manufacturer,
      model: snapshot.system.model,
      cpu: snapshot.cpu,
      platform: snapshot.os.platform,
      distro: snapshot.os.distro,
      arch: snapshot.os.arch,
      memoryBucketGiB: snapshot.runtime.memoryBucketGiB,
    })),
    mac: snapshot.network.macAddresses.slice(0, MAX_MAC_ADDRESSES).map((value) => componentHash('mac', value)),
  });
  return Object.freeze({
    version: MACHINE_IDENTITY_VERSION,
    fingerprint: sha256(`freecode:machine-fingerprint:v${MACHINE_IDENTITY_VERSION}\0${stableJson(snapshot)}`),
    quality,
    components: Object.freeze(components),
    snapshot,
  });
}

export function encodeMachineIdentity(identity) {
  const payload = { v: identity?.version, f: identity?.fingerprint, q: identity?.quality, c: identity?.components };
  if (payload.v !== MACHINE_IDENTITY_VERSION || !HASH_PATTERN.test(payload.f || '')) {
    throw new TypeError('invalid machine identity');
  }
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}
