import { describe, expect, it } from "vitest";
import { AuthenticationError } from "../../crypto-core/src/packet.js";
import {
  DoubleRatchet,
  ReplayError,
  StateError,
  generateKeyPair,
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

async function expectRejection(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("Expected promise to reject");
}

async function makePair(
  associatedData: Uint8Array = enc("session-1"),
  sharedSecret: Uint8Array = rand(32),
) {
  const aliceEk = await generateKeyPair();
  const bobEk = await generateKeyPair();
  const alice = await DoubleRatchet.initiator({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { publicKey: aliceEk.publicKey.slice(), privateKey: aliceEk.privateKey.slice() },
    remotePublicKey: bobEk.publicKey.slice(),
    associatedData: associatedData.slice(),
  });
  const bob = await DoubleRatchet.responder({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { publicKey: bobEk.publicKey.slice(), privateKey: bobEk.privateKey.slice() },
    remotePublicKey: aliceEk.publicKey.slice(),
    associatedData: associatedData.slice(),
  });
  return { alice, bob };
}

describe("Experiment 03 – Replay", () => {
  it("rejects a previously accepted packet when it is resent", async () => {
    const { alice, bob } = await makePair();

    const p0 = await alice.encrypt(enc("message 0"));
    const p1 = await alice.encrypt(enc("message 1"));

    // Immediate duplicate replay
    expect(dec(await bob.decrypt(p0))).toBe("message 0");
    const afterP0 = JSON.stringify(await bob.snapshot());
    await expect(bob.decrypt(p0)).rejects.toThrow(ReplayError);
    expect(JSON.stringify(await bob.snapshot())).toBe(afterP0);

    // Replay of earlier and latest packets in the current receiving chain
    expect(dec(await bob.decrypt(p1))).toBe("message 1");
    const afterP1 = JSON.stringify(await bob.snapshot());
    await expect(bob.decrypt(p0)).rejects.toThrow(ReplayError);
    await expect(bob.decrypt(p1)).rejects.toThrow(ReplayError);
    expect(JSON.stringify(await bob.snapshot())).toBe(afterP1);

    // Replay from a superseded DH chain after a ping-pong ratchet turn
    const r0 = await bob.encrypt(enc("reply 0"));
    expect(dec(await alice.decrypt(r0))).toBe("reply 0");
    const a1 = await alice.encrypt(enc("after ratchet"));
    expect(dec(await bob.decrypt(a1))).toBe("after ratchet");

    const afterRatchet = JSON.stringify(await bob.snapshot());
    const oldChainErr = await expectRejection(bob.decrypt(p0));
    expect(oldChainErr instanceof StateError || oldChainErr instanceof AuthenticationError).toBe(true);
    expect(JSON.stringify(await bob.snapshot())).toBe(afterRatchet);

    // Backward replay (reflection): sender receives its own packet
    const reflectPair = await makePair(enc("session-reflect"));
    const mirror = await reflectPair.alice.encrypt(enc("mirror"));
    const aliceBefore = JSON.stringify(await reflectPair.alice.snapshot());
    await expect(reflectPair.alice.decrypt(mirror)).rejects.toThrow(AuthenticationError);
    expect(JSON.stringify(await reflectPair.alice.snapshot())).toBe(aliceBefore);
  });

  it("rejects a packet from another session", async () => {
    const session1 = await makePair(enc("session-A"));
    const session2 = await makePair(enc("session-B"));

    const foreignP0 = await session1.alice.encrypt(enc("from session A"));

    // Rejected before session 2 has processed any packet
    await expect(session2.bob.decrypt(foreignP0)).rejects.toThrow(AuthenticationError);

    // Session 2 remains healthy and rejects foreign packets after advancing too
    const validP0 = await session2.alice.encrypt(enc("from session B"));
    expect(dec(await session2.bob.decrypt(validP0))).toBe("from session B");

    const beforeForeign = JSON.stringify(await session2.bob.snapshot());
    const crossErr = await expectRejection(session2.bob.decrypt(foreignP0));
    expect(crossErr instanceof StateError || crossErr instanceof AuthenticationError).toBe(true);
    expect(JSON.stringify(await session2.bob.snapshot())).toBe(beforeForeign);

    // Even with the same sharedSecret, different session associatedData is rejected
    const shared = rand(32);
    const sameSecretA = await makePair(enc("session-id-1"), shared);
    const sameSecretB = await makePair(enc("session-id-2"), shared);
    const pktA = await sameSecretA.alice.encrypt(enc("same secret, wrong session"));
    await expect(sameSecretB.bob.decrypt(pktA)).rejects.toThrow(AuthenticationError);
  });
});