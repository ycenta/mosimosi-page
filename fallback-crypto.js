'use strict';

// Pure JavaScript PBKDF2-SHA256 and AES-256-GCM, byte-for-byte compatible with
// WebCrypto. Browsers hide crypto.subtle on plain http:// pages other than
// localhost (e.g. the page the agent serves on the local network): the client
// uses this instead there. crypto.getRandomValues stays available everywhere.

(function (global) {
  // ------------------------------------------------------------------ SHA-256

  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const W = new Uint32Array(64);

  /** One compression of the 16 words in `block` into `state` (8 words). */
  function compress(state, block) {
    for (let i = 0; i < 16; i++) W[i] = block[i];
    for (let i = 16; i < 64; i++) {
      const a = W[i - 15], b = W[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    let a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6], h = state[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0; state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
    state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0; state[6] = (state[6] + g) | 0; state[7] = (state[7] + h) | 0;
  }

  /** SHA-256 of `bytes`, continuing from `state` after `prefixLen` bytes already hashed. */
  function sha256(bytes, state = Int32Array.from(IV), prefixLen = 0) {
    state = Int32Array.from(state);
    const total = prefixLen + bytes.length;
    const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor((total * 8) / 0x100000000));
    view.setUint32(padded.length - 4, (total * 8) >>> 0);
    const block = new Int32Array(16);
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i++) block[i] = view.getInt32(off + i * 4);
      compress(state, block);
    }
    return state;
  }

  const stateBytes = (state) => {
    const out = new Uint8Array(32);
    const view = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) view.setInt32(i * 4, state[i]);
    return out;
  };

  /** PBKDF2-HMAC-SHA256, with the inner and outer pad states computed once. */
  function pbkdf2(password, salt, iterations, length) {
    let key = password;
    if (key.length > 64) key = stateBytes(sha256(key));
    const pad = (byte) => {
      const p = new Uint8Array(64).fill(byte);
      for (let i = 0; i < key.length; i++) p[i] ^= key[i];
      const block = new Int32Array(16);
      const view = new DataView(p.buffer);
      for (let i = 0; i < 16; i++) block[i] = view.getInt32(i * 4);
      const state = Int32Array.from(IV);
      compress(state, block);
      return state;
    };
    const inner = pad(0x36);
    const outer = pad(0x5c);
    const hmac = (message) => sha256(stateBytes(sha256(message, inner, 64)), outer, 64);

    // Fast path for 32-byte messages (every iteration after the first).
    const block = new Int32Array(16);
    block[8] = 0x80000000 | 0;
    block[15] = (64 + 32) * 8;
    const fast = (u) => {
      for (let i = 0; i < 8; i++) block[i] = u[i];
      const s1 = Int32Array.from(inner);
      compress(s1, block);
      for (let i = 0; i < 8; i++) block[i] = s1[i];
      const s2 = Int32Array.from(outer);
      compress(s2, block);
      return s2;
    };

    const out = new Uint8Array(length);
    for (let index = 1, done = 0; done < length; index++) {
      const first = new Uint8Array(salt.length + 4);
      first.set(salt);
      new DataView(first.buffer).setUint32(salt.length, index);
      let u = hmac(first);
      const t = Int32Array.from(u);
      for (let i = 1; i < iterations; i++) {
        u = fast(u);
        for (let j = 0; j < 8; j++) t[j] ^= u[j];
      }
      const bytes = stateBytes(t);
      out.set(bytes.subarray(0, Math.min(32, length - done)), done);
      done += 32;
    }
    return out;
  }

  // ------------------------------------------------------------------ AES-256

  const SBOX = new Uint8Array(256);
  const T0 = new Uint32Array(256), T1 = new Uint32Array(256), T2 = new Uint32Array(256), T3 = new Uint32Array(256);
  (function init() {
    // Builds the S-box from GF(2^8) inverses, then the round tables.
    const exp = new Uint8Array(512), log = new Uint8Array(256);
    for (let i = 0, x = 1; i < 255; i++) {
      exp[i] = x;
      log[x] = i;
      x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0);
      x &= 0xff;
    }
    for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
    for (let i = 0; i < 256; i++) {
      let inv = i === 0 ? 0 : exp[255 - log[i]];
      let s = inv;
      for (let r = 0; r < 4; r++) {
        inv = ((inv << 1) | (inv >> 7)) & 0xff;
        s ^= inv;
      }
      SBOX[i] = s ^ 0x63;
    }
    const xt = (x) => ((x << 1) ^ (x & 0x80 ? 0x11b : 0)) & 0xff;
    for (let i = 0; i < 256; i++) {
      const s = SBOX[i], s2 = xt(s), s3 = s2 ^ s;
      T0[i] = ((s2 << 24) | (s << 16) | (s << 8) | s3) >>> 0;
      T1[i] = ((s3 << 24) | (s2 << 16) | (s << 8) | s) >>> 0;
      T2[i] = ((s << 24) | (s3 << 16) | (s2 << 8) | s) >>> 0;
      T3[i] = ((s << 24) | (s << 16) | (s3 << 8) | s2) >>> 0;
    }
  })();

  function expandKey(key) {
    const w = new Uint32Array(60);
    const view = new DataView(key.buffer, key.byteOffset, 32);
    for (let i = 0; i < 8; i++) w[i] = view.getUint32(i * 4);
    let rcon = 1;
    for (let i = 8; i < 60; i++) {
      let t = w[i - 1];
      if (i % 8 === 0) {
        t = ((SBOX[(t >>> 16) & 0xff] << 24) | (SBOX[(t >>> 8) & 0xff] << 16) | (SBOX[t & 0xff] << 8) | SBOX[t >>> 24]) ^ (rcon << 24);
        rcon = ((rcon << 1) ^ (rcon & 0x80 ? 0x11b : 0)) & 0xff;
      } else if (i % 8 === 4) {
        t = (SBOX[t >>> 24] << 24) | (SBOX[(t >>> 16) & 0xff] << 16) | (SBOX[(t >>> 8) & 0xff] << 8) | SBOX[t & 0xff];
      }
      w[i] = (w[i - 8] ^ t) >>> 0;
    }
    return w;
  }

  /** Encrypts one block given as 4 words; returns 4 words. */
  function encryptBlock(w, s0, s1, s2, s3) {
    s0 ^= w[0]; s1 ^= w[1]; s2 ^= w[2]; s3 ^= w[3];
    let k = 4;
    for (let round = 1; round < 14; round++) {
      const t0 = T0[s0 >>> 24] ^ T1[(s1 >>> 16) & 0xff] ^ T2[(s2 >>> 8) & 0xff] ^ T3[s3 & 0xff] ^ w[k];
      const t1 = T0[s1 >>> 24] ^ T1[(s2 >>> 16) & 0xff] ^ T2[(s3 >>> 8) & 0xff] ^ T3[s0 & 0xff] ^ w[k + 1];
      const t2 = T0[s2 >>> 24] ^ T1[(s3 >>> 16) & 0xff] ^ T2[(s0 >>> 8) & 0xff] ^ T3[s1 & 0xff] ^ w[k + 2];
      const t3 = T0[s3 >>> 24] ^ T1[(s0 >>> 16) & 0xff] ^ T2[(s1 >>> 8) & 0xff] ^ T3[s2 & 0xff] ^ w[k + 3];
      s0 = t0; s1 = t1; s2 = t2; s3 = t3;
      k += 4;
    }
    const last = (a, b, c, d, key) =>
      (((SBOX[a >>> 24] << 24) | (SBOX[(b >>> 16) & 0xff] << 16) | (SBOX[(c >>> 8) & 0xff] << 8) | SBOX[d & 0xff]) ^ key) >>> 0;
    return [last(s0, s1, s2, s3, w[56]), last(s1, s2, s3, s0, w[57]), last(s2, s3, s0, s1, w[58]), last(s3, s0, s1, s2, w[59])];
  }

  // ------------------------------------------------------------------ GCM

  /** Multiplies X by H in GF(2^128) (both 4 big-endian words), GCM bit order. */
  function gmul(x, h) {
    let z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    let v0 = h[0], v1 = h[1], v2 = h[2], v3 = h[3];
    for (let i = 0; i < 128; i++) {
      if ((x[i >>> 5] >>> (31 - (i & 31))) & 1) {
        z0 ^= v0; z1 ^= v1; z2 ^= v2; z3 ^= v3;
      }
      const lsb = v3 & 1;
      v3 = (v3 >>> 1) | (v2 << 31);
      v2 = (v2 >>> 1) | (v1 << 31);
      v1 = (v1 >>> 1) | (v0 << 31);
      v0 = v0 >>> 1;
      if (lsb) v0 ^= 0xe1000000;
    }
    return [z0 >>> 0, z1 >>> 0, z2 >>> 0, z3 >>> 0];
  }

  function ghash(h, aad, data) {
    let y = [0, 0, 0, 0];
    const absorb = (bytes) => {
      for (let off = 0; off < bytes.length; off += 16) {
        const block = new Uint8Array(16);
        block.set(bytes.subarray(off, off + 16));
        const v = new DataView(block.buffer);
        y = gmul([y[0] ^ v.getUint32(0), y[1] ^ v.getUint32(4), y[2] ^ v.getUint32(8), y[3] ^ v.getUint32(12)], h);
      }
    };
    absorb(aad);
    absorb(data);
    const bitsA = aad.length * 8, bitsC = data.length * 8;
    return gmul(
      [y[0] ^ Math.floor(bitsA / 0x100000000), y[1] ^ (bitsA >>> 0), y[2] ^ Math.floor(bitsC / 0x100000000), y[3] ^ (bitsC >>> 0)],
      h,
    );
  }

  /** CTR keystream from counter block J0+1. */
  function ctr(w, iv, input) {
    const out = new Uint8Array(input.length);
    const ivView = new DataView(iv.buffer, iv.byteOffset, 12);
    const n0 = ivView.getUint32(0), n1 = ivView.getUint32(4), n2 = ivView.getUint32(8);
    const ks = new Uint8Array(16);
    const ksView = new DataView(ks.buffer);
    for (let off = 0, counter = 2; off < input.length; off += 16, counter++) {
      const e = encryptBlock(w, n0, n1, n2, counter >>> 0);
      for (let i = 0; i < 4; i++) ksView.setUint32(i * 4, e[i]);
      const end = Math.min(16, input.length - off);
      for (let i = 0; i < end; i++) out[off + i] = input[off + i] ^ ks[i];
    }
    return out;
  }

  function tag(w, iv, aad, ciphertext) {
    const h = encryptBlock(w, 0, 0, 0, 0);
    const s = ghash(h, aad, ciphertext);
    const ivView = new DataView(iv.buffer, iv.byteOffset, 12);
    const j0 = encryptBlock(w, ivView.getUint32(0), ivView.getUint32(4), ivView.getUint32(8), 1);
    const out = new Uint8Array(16);
    const view = new DataView(out.buffer);
    for (let i = 0; i < 4; i++) view.setUint32(i * 4, (s[i] ^ j0[i]) >>> 0);
    return out;
  }

  /** ciphertext ‖ tag, like WebCrypto. */
  function gcmEncrypt(key, iv, plain, aad) {
    const w = expandKey(key);
    const body = ctr(w, iv, plain);
    const out = new Uint8Array(body.length + 16);
    out.set(body);
    out.set(tag(w, iv, aad, body), body.length);
    return out;
  }

  /** The plaintext, or null when the tag does not match. */
  function gcmDecrypt(key, iv, sealed, aad) {
    if (sealed.length < 16) return null;
    const w = expandKey(key);
    const body = sealed.subarray(0, sealed.length - 16);
    const expected = tag(w, iv, aad, body);
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= expected[i] ^ sealed[body.length + i];
    if (diff) return null;
    return ctr(w, iv, body);
  }

  global.MosiFallbackCrypto = { sha256: (b) => stateBytes(sha256(b)), pbkdf2, gcmEncrypt, gcmDecrypt };
})(typeof window !== 'undefined' ? window : globalThis);
