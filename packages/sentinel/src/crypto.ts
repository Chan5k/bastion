import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
const MAGIC = Buffer.from('BSEN1');
export function encryptArtifact(bytes: Buffer, key: string, identity: string): Buffer {
  const secret = Buffer.from(key, 'base64');
  if (secret.length !== 32) throw new Error('Invalid Sentinel artifact key.');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', secret, iv);
  cipher.setAAD(Buffer.from(identity));
  const encrypted = Buffer.concat([cipher.update(bytes), cipher.final()]);
  return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), encrypted]);
}
export function decryptArtifact(bytes: Buffer, key: string, identity: string): Buffer {
  if (bytes.length < 33 || !bytes.subarray(0, 5).equals(MAGIC))
    throw new Error('Invalid encrypted Sentinel artifact.');
  const cipher = createDecipheriv('aes-256-gcm', Buffer.from(key, 'base64'), bytes.subarray(5, 17));
  cipher.setAAD(Buffer.from(identity));
  cipher.setAuthTag(bytes.subarray(17, 33));
  return Buffer.concat([cipher.update(bytes.subarray(33)), cipher.final()]);
}
