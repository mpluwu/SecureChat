import { describe, expect, it } from "vitest";
import { fromBase64, toBase64 } from "../../crypto-core/src/kdf.js";
import {
  HEADER_LEN,
  NONCE_LEN,
  TAG_LEN,
  AuthenticationError,
  PacketFormatError,
} from "../../crypto-core/src/packet.js";
import {
  DoubleRatchet,
  StateError,
  generateKeyPair,
  generateStateKey,
  openState,
  sealState,
} from "../../crypto-core/src/ratchet.js";

// Owner: C – PDF §10
const webCrypto = (
  globalThis as unknown as {
    crypto: { getRandomValues: <T extends ArrayBufferView>(array: T) => T };
  }
).crypto;

const rand = (n: number): Uint8Array => webCrypto.getRandomValues(new Uint8Array(n));
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);

function writeU32BE(bytes: Uint8Array, offset: number, value: number): void {
  new DataView(bytes.buffer, bytes.byteOffset + offset, 4).setUint32(0, value >>> 0, false);
}

async function makePair() {
  const sharedSecret = rand(32);
  const ad = enc("session-state-integrity");
  const aliceEk = await generateKeyPair();
  const bobEk = await generateKeyPair();

  const alice = await DoubleRatchet.initiator({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { publicKey: aliceEk.publicKey.slice(), privateKey: aliceEk.privateKey.slice() },
    remotePublicKey: bobEk.publicKey.slice(),
    associatedData: ad.slice(),
  });
  const bob = await DoubleRatchet.responder({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { publicKey: bobEk.publicKey.slice(), privateKey: bobEk.privateKey.slice() },
    remotePublicKey: aliceEk.publicKey.slice(),
    associatedData: ad.slice(),
  });

  return { alice, bob };
}

describe("Experiment 07 – State integrity", () => {
  it("a forged packet is rejected", async () => {
    const { alice, bob } = await makePair();

    const m0 = await alice.encrypt(enc("setup"));
    expect(dec(await bob.decrypt(m0))).toBe("setup");

    const m1 = await alice.encrypt(enc("real message"));
    const before = JSON.stringify(await bob.snapshot());

    // 1. Modified ciphertext byte
    const badCt = m1.slice();
    badCt[HEADER_LEN + NONCE_LEN] = badCt[HEADER_LEN + NONCE_LEN]! ^ 0x01;
    await expect(bob.decrypt(badCt)).rejects.toThrow(AuthenticationError);
    expect(JSON.stringify(await bob.snapshot())).toBe(before);

    // 2. Modified GCM tag byte
    const badTag = m1.slice();
    badTag[badTag.length - 1] = badTag[badTag.length - 1]! ^ 0x01;
    await expect(bob.decrypt(badTag)).rejects.toThrow(AuthenticationError);
    expect(JSON.stringify(await bob.snapshot())).toBe(before);

    // 3. Forged packet carrying a new DH public key (triggers speculative DH ratchet on clone)
    const fakeDhPacket = m1.slice();
    fakeDhPacket.set((await generateKeyPair()).publicKey, 2);
    writeU32BE(fakeDhPacket, 34, 1); // matches bob.nr so it reaches speculative DH step + openMessage
    writeU32BE(fakeDhPacket, 38, 0);
    await expect(bob.decrypt(fakeDhPacket)).rejects.toThrow(AuthenticationError);
    expect(JSON.stringify(await bob.snapshot())).toBe(before);

    // 4. Malformed framing
    await expect(bob.decrypt(rand(10))).rejects.toThrow(PacketFormatError);
    expect(JSON.stringify(await bob.snapshot())).toBe(before);

    // 5. Counter mismatch (n = 2 instead of expected nr = 1)
    const badCounter = m1.slice();
    writeU32BE(badCounter, 38, 2);
    await expect(bob.decrypt(badCounter)).rejects.toThrow(StateError);
    expect(JSON.stringify(await bob.snapshot())).toBe(before);
  });

  it("the next valid packet after a forged one still decrypts", async () => {
    const { alice, bob } = await makePair();

    const m0 = await alice.encrypt(enc("m0"));
    expect(dec(await bob.decrypt(m0))).toBe("m0");

    const realM1 = await alice.encrypt(enc("genuine m1"));
    const before = JSON.stringify(await bob.snapshot());

    // Forge ciphertext and forge a new-DH-key packet right before delivering realM1
    const forgedTag = realM1.slice();
    forgedTag[realM1.length - TAG_LEN] = forgedTag[realM1.length - TAG_LEN]! ^ 0x80;
    await expect(bob.decrypt(forgedTag)).rejects.toThrow(AuthenticationError);

    const forgedDh = realM1.slice();
    forgedDh.set((await generateKeyPair()).publicKey, 2);
    writeU32BE(forgedDh, 34, 1);
    writeU32BE(forgedDh, 38, 0);
    await expect(bob.decrypt(forgedDh)).rejects.toThrow(AuthenticationError);

    expect(JSON.stringify(await bob.snapshot())).toBe(before);

    // Real m1 and the next ratchet turn still work cleanly
    expect(dec(await bob.decrypt(realM1))).toBe("genuine m1");
    const reply = await bob.encrypt(enc("bob reply"));
    expect(dec(await alice.decrypt(reply))).toBe("bob reply");
  });

  it("rejects tampered, wrong-key, or wrong-context sealed state blobs", async () => {
    const { alice, bob } = await makePair();
    const m0 = await alice.encrypt(enc("persist me"));
    expect(dec(await bob.decrypt(m0))).toBe("persist me");

    const key = await generateStateKey();
    const otherKey = await generateStateKey();
    const snap = await bob.snapshot();
    const sealed = await sealState(snap, key, "bob:conv-1");

    // Wrong key, wrong context, truncated, invalid base64, and flipped byte all reject
    await expect(openState(sealed, otherKey, "bob:conv-1")).rejects.toThrow(StateError);
    await expect(openState(sealed, key, "bob:conv-2")).rejects.toThrow(StateError);
    await expect(openState(sealed.slice(0, -4), key, "bob:conv-1")).rejects.toThrow(StateError);
    await expect(openState("not base64!", key, "bob:conv-1")).rejects.toThrow(StateError);

    const rawBlob = fromBase64(sealed);
    rawBlob[rawBlob.length - 1] = rawBlob[rawBlob.length - 1]! ^ 0x01;
    await expect(openState(toBase64(rawBlob), key, "bob:conv-1")).rejects.toThrow(StateError);

    // Valid sealed state opens and restores cleanly
    const restored = await DoubleRatchet.restore(await openState(sealed, key, "bob:conv-1"));
    const reply = await restored.encrypt(enc("after restore"));
    expect(dec(await alice.decrypt(reply))).toBe("after restore");
  });
});