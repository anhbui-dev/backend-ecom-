import { scryptSync } from 'node:crypto';
import { hashPassword, verifyPassword } from './password.util';

describe('password util', () => {
  it('hashes a password into scrypt$salt$hash format', async () => {
    const hash = await hashPassword('correct horse battery');
    const parts = hash.split('$');
    expect(parts).toHaveLength(3);
    expect(parts[0]).toBe('scrypt');
    expect(parts[1]).toMatch(/^[0-9a-f]{32}$/);
    expect(parts[2]).toMatch(/^[0-9a-f]{128}$/);
  });

  it('derives hashes with the documented scrypt parameters', async () => {
    const hash = await hashPassword('correct horse battery');
    const [, saltHex, hashHex] = hash.split('$');
    const expected = scryptSync(
      'correct horse battery',
      Buffer.from(saltHex, 'hex'),
      64,
      { N: 16384, r: 8, p: 1 },
    ).toString('hex');
    expect(hashHex).toBe(expected);
  });

  it('rejects a hash made with a wrong salt length even if the digest matches', async () => {
    const shortSalt = Buffer.from('aabbccdd', 'hex');
    const digest = scryptSync('secret-password', shortSalt, 64, {
      N: 16384,
      r: 8,
      p: 1,
    }).toString('hex');
    await expect(
      verifyPassword(
        'secret-password',
        `scrypt$${shortSalt.toString('hex')}$${digest}`,
      ),
    ).resolves.toBe(false);
  });

  it('rejects non-canonical stored hash formats even when the digest matches', async () => {
    const salt = Buffer.from('aabbccddeeff00112233445566778899', 'hex');
    const saltHex = salt.toString('hex');
    const options = { N: 16384, r: 8, p: 1 };
    const digest = scryptSync('secret-password', salt, 64, options).toString(
      'hex',
    );
    const emptySaltDigest = scryptSync(
      'secret-password',
      Buffer.alloc(0),
      64,
      options,
    ).toString('hex');
    const nonCanonical = [
      `scrypt$${saltHex}$${digest}$extra`,
      `scrypt$${saltHex.toUpperCase()}$${digest}`,
      `scrypt$${'z'.repeat(32)}$${emptySaltDigest}`,
      `scrypt$${saltHex}$${digest.toUpperCase()}`,
    ];
    for (const stored of nonCanonical) {
      await expect(verifyPassword('secret-password', stored)).resolves.toBe(
        false,
      );
    }
  });

  it('uses a fresh salt for the same password', async () => {
    const first = await hashPassword('same-password');
    const second = await hashPassword('same-password');
    expect(first).not.toBe(second);
    await expect(verifyPassword('same-password', first)).resolves.toBe(true);
    await expect(verifyPassword('same-password', second)).resolves.toBe(true);
  });

  it('verifies the correct password', async () => {
    const hash = await hashPassword('correct horse battery');
    await expect(verifyPassword('correct horse battery', hash)).resolves.toBe(
      true,
    );
  });

  it('rejects a wrong password', async () => {
    const hash = await hashPassword('correct horse battery');
    await expect(verifyPassword('wrong password', hash)).resolves.toBe(false);
  });

  it('returns false for malformed or tampered stored hashes', async () => {
    const valid = await hashPassword('secret-password');
    const [prefix, saltHex, hashHex] = valid.split('$');
    const flippedFirst = hashHex[0] === 'a' ? 'b' : 'a';
    const tamperedHash = `${prefix}$${saltHex}$${flippedFirst}${hashHex.slice(1)}`;
    const malformedHashes = [
      '',
      'plain',
      'bcrypt$aa$bb',
      `bcrypt$${saltHex}$${hashHex}`,
      `scrypt$${saltHex}$${hashHex.slice(0, -1)}`,
      `scrypt$${saltHex}$${hashHex}0`,
      `scrypt$zzzz$${hashHex}`,
      tamperedHash,
    ];
    for (const malformed of malformedHashes) {
      await expect(verifyPassword('secret-password', malformed)).resolves.toBe(
        false,
      );
    }
    await expect(
      verifyPassword('secret-password', null as unknown as string),
    ).resolves.toBe(false);
  });
});
