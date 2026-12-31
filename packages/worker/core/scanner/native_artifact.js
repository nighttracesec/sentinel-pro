'use strict';

const MAGIC_BYTES = {
  ELF: [0x7f, 0x45, 0x4c, 0x46],
  PE: [0x4d, 0x5a],
  MACHO32: [0xfe, 0xed, 0xfa, 0xce],
  MACHO64: [0xfe, 0xed, 0xfa, 0xcf],
  MACHO_FAT: [0xca, 0xfe, 0xba, 0xbe],
  WASM: [0x00, 0x61, 0x73, 0x6d]
};

const NETWORK_INDICATORS = [
  'ws2_32.dll', 'winhttp.dll', 'wininet.dll', 'urlmon.dll',
  'WinHTTP', 'InternetOpen', 'HttpSend', 'URLDownload',
  'getaddrinfo', 'connect', 'socket', 'sendto', 'recvfrom',
  'gethostbyname', 'inet_addr', 'WSAStartup'
];

const EXECUTION_INDICATORS = [
  'CreateProcess', 'VirtualAlloc', 'WriteProcessMemory',
  'CreateThread', 'NtCreateThread', 'RtlCreateUserThread',
  'LoadLibrary', 'GetProcAddress', 'ShellExecute',
  'system', 'popen', 'execve', 'fork', 'dlopen'
];

const CRYPTO_INDICATORS = [
  'CryptEncrypt', 'CryptDecrypt', 'CryptAcquireContext',
  'BCryptEncrypt', 'BCryptDecrypt', 'AES', 'RSA',
  'EVP_Encrypt', 'EVP_Decrypt', 'ssl_', 'tls_'
];

const PACKED_INDICATORS = [
  'UPX', 'ASPack', 'PECompact', 'Themida',
  'VMProtect', 'Armadillo', 'Obsidium'
];

const SEVERITY_MAP = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0
};

const SEVERITY_FROM_NUM = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

class NativeArtifact {
  constructor({ clock = null } = {}) {
    this._clock = clock;
  }

  analyze(filePath, content) {
    if (!content || content.length < 4) return null;

    const format = this._detectFormat(content);
    if (!format) return null;

    const size = content.length;
    const entropy = this._calculateEntropy(content);
    const strings = this._extractStrings(content);
    const indicators = this._classifyIndicators(strings, format);
    const architecture = this._detectArchitecture(content, format);
    const severity = this._determineSeverity(indicators, entropy);
    const confidence = this._calculateConfidence(indicators, entropy, size);

    return {
      channel: 'NATIVE_ARTIFACT',
      type: 'NATIVE_ARTIFACT',
      threatType: 'NATIVE',
      file: filePath,
      format: format,
      architecture: architecture,
      size: size,
      entropy: entropy,
      imports: indicators.network.concat(indicators.execution).concat(indicators.crypto),
      exports: [],
      strings: strings.slice(0, 100),
      indicators: indicators,
      severity: severity,
      confidence: confidence,
      provenance: {
        provider: 'native-artifact',
        query: 'file:' + filePath,
        analyzedAt: (this._clock ? this._clock() : new Date()).toISOString(),
        size: size,
        entropy: entropy
      }
    };
  }

  _detectFormat(buffer) {
    for (const [format, magic] of Object.entries(MAGIC_BYTES)) {
      let match = true;
      for (let i = 0; i < magic.length; i++) {
        if (buffer[i] !== magic[i]) { match = false; break; }
      }
      if (match) return format;
    }
    return null;
  }

  _detectArchitecture(buffer, format) {
    if (format === 'PE') {
      if (buffer.length < 0x40) return 'unknown';
      const peOffset = buffer.readUInt16LE(0x3c);
      if (buffer.length < peOffset + 24) return 'unknown';
      const machine = buffer.readUInt16LE(peOffset + 4);
      if (machine === 0x8664) return 'x64';
      if (machine === 0x014c) return 'x86';
      if (machine === 0xaa64) return 'arm64';
      return 'unknown';
    }
    if (format === 'ELF') {
      const arch = buffer[4];
      if (arch === 1) return 'x86';
      if (arch === 2) return 'x64';
      if (arch === 3) return 'x86_64';
      if (arch === 18) return 'arm';
      if (arch === 40) return 'arm64';
      return 'unknown';
    }
    return 'unknown';
  }

  _calculateEntropy(buffer) {
    const freq = new Array(256).fill(0);
    const len = buffer.length;
    for (let i = 0; i < len; i++) {
      freq[buffer[i]]++;
    }
    let entropy = 0;
    for (let i = 0; i < 256; i++) {
      if (freq[i] === 0) continue;
      const p = freq[i] / len;
      entropy -= p * Math.log2(p);
    }
    return Math.round(entropy * 100) / 100;
  }

  _extractStrings(buffer, minLen = 4) {
    const strings = [];
    let current = '';
    for (let i = 0; i < buffer.length; i++) {
      const b = buffer[i];
      if (b >= 0x20 && b < 0x7f) {
        current += String.fromCharCode(b);
      } else {
        if (current.length >= minLen) strings.push(current);
        current = '';
      }
    }
    if (current.length >= minLen) strings.push(current);
    return strings;
  }

  _classifyIndicators(strings, format) {
    const lower = strings.map(s => s.toLowerCase());
    const network = strings.filter((s, i) =>
      NETWORK_INDICATORS.some(ind => lower[i].includes(ind.toLowerCase()))
    );
    const execution = strings.filter((s, i) =>
      EXECUTION_INDICATORS.some(ind => lower[i].includes(ind.toLowerCase()))
    );
    const crypto = strings.filter((s, i) =>
      CRYPTO_INDICATORS.some(ind => lower[i].includes(ind.toLowerCase()))
    );
    const packed = strings.filter((s, i) =>
      PACKED_INDICATORS.some(ind => lower[i].includes(ind.toLowerCase()))
    );
    const highEntropy = strings.filter(s => s.length > 100);
    return { network, execution, crypto, packed, highEntropy };
  }

  _determineSeverity(indicators, entropy) {
    const totalHighRisk = indicators.network.length +
      indicators.execution.length +
      indicators.crypto.length;
    const hasPacker = indicators.packed.length > 0;

    if (indicators.network.length > 0 && indicators.execution.length > 0) {
      return 'CRITICAL';
    }
    if (totalHighRisk >= 3 || (totalHighRisk >= 2 && hasPacker)) {
      return 'HIGH';
    }
    if (totalHighRisk >= 1 || entropy > 7.0 || hasPacker) {
      return 'MEDIUM';
    }
    return 'LOW';
  }

  _calculateConfidence(indicators, entropy, size) {
    let confidence = 0.3;
    if (indicators.network.length > 0) confidence += 0.2;
    if (indicators.execution.length > 0) confidence += 0.2;
    if (indicators.crypto.length > 0) confidence += 0.1;
    if (entropy > 7.0) confidence += 0.1;
    if (size > 100000) confidence += 0.05;
    return Math.min(confidence, 1.0);
  }
}

module.exports = { NativeArtifact };
