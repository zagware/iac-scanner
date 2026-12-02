// TypeScript fixture: type annotations, generics, type-only imports. No real key material.
import { createHmac, generateKeyPairSync, type KeyObject } from 'node:crypto';
import type { Hash } from 'crypto';
import nodeCrypto = require('crypto');
import * as forge from 'node-forge';
import { SignJWT, jwtVerify, type JWTPayload } from 'jose';

interface KeyPair<T extends KeyObject = KeyObject> {
  publicKey: T;
  privateKey: T;
}

export function mac(data: string, key: Buffer): string {
  return createHmac('sha256', key).update(data).digest('hex');
}

export const pair: KeyPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

export function weak<T extends Buffer>(key: T): Map<string, Hash | T> {
  const iv: Buffer = nodeCrypto.randomBytes(8);
  const cipher = nodeCrypto.createCipheriv('des-ede3-cbc' as const, key, iv);
  return new Map<string, Hash | T>([['iv', iv as T], ['out', cipher.final() as T]]);
}

export async function token(payload: JWTPayload, key: CryptoKey): Promise<string> {
  return new SignJWT(payload).setIssuedAt().setProtectedHeader({ alg: 'ES256' }).sign(key);
}

export async function verify(jwt: string, key: CryptoKey): Promise<JWTPayload> {
  const { payload } = await jwtVerify<JWTPayload>(jwt, key, { algorithms: ['HS256'] });
  return payload;
}

export function forgeCipher(key: string): forge.cipher.BlockCipher {
  const md = forge.md.sha1.create();
  const c = forge.cipher.createCipher('3DES-CBC', key);
  return md && c;
}
