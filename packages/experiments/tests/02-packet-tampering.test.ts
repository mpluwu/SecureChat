import { describe, expect, it } from "vitest";
import {
  HEADER_LEN,
  NONCE_LEN,
  TAG_LEN,
  AuthenticationError,
  PacketFormatError,
} from "../../crypto-core/src/packet.js";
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

function writeU32BE(bytes: Uint8Array, offset: number, value: number): void {
  new DataView(bytes.buffer, bytes.byteOffset + offset, 4).setUint32(0, value >>> 0, false);
}

function encodeSessionAd(ctx: { sessionId: string; sender: string; receiver: string }): Uint8Array {
  const parts = [ctx.sessionId, ctx.sender, ctx.receiver].map(enc);
  const out: number[] = [];
  for (const part of parts) {
    const len = new Uint8Array(4);
    writeU32BE(len, 0, part.length);
    out.push(...len, ...part);
  }
  return Uint8Array.from(out);
}

async function expectRejection(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("Expected promise to reject");
}

async function makePair(ad: Uint8Array = encodeSessionAd({ sessionId: "sess-1", sender: "alice", receiver: "bob" })) {
  const sharedSecret = rand(32);
  const aliceEk = await generateKeyPair();
  const bobEk = await generateKeyPair();
  const alicePub = aliceEk.publicKey.slice();
  const alicePriv = aliceEk.privateKey.slice();
  const bobPub = bobEk.publicKey.slice();
  const bobPriv = bobEk.privateKey.slice();

  const alice = await DoubleRatchet.initiator({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { publicKey: alicePub.slice(), privateKey: alicePriv.slice() },
    remotePublicKey: bobPub.slice(),
    associatedData: ad.slice(),
  });
  const bob = await DoubleRatchet.responder({
    sharedSecret: sharedSecret.slice(),
    ownKeyPair: { publicKey: bobPub.slice(), privateKey: bobPriv.slice() },
    remotePublicKey: alicePub.slice(),
    associatedData: ad.slice(),
  });

  return { sharedSecret, alicePub, bobPub, bobPriv, alice, bob };
}

describe("Experiment 02 – Packet tampering", () => {
  it("rejects a packet with a modified ciphertext byte", async () => {
    const { alice, bob } = await makePair();
    const packet = await alice.encrypt(enc("secret message for tampering test"));
    const before = JSON.stringify(await bob.snapshot());

    const ctStart = HEADER_LEN + NONCE_LEN;
    const ctEnd = packet.length - TAG_LEN;

    for (let i = ctStart; i < ctEnd; i++) {
      const tampered = packet.slice();
      tampered[i] = tampered[i]! ^ 0x01;
      await expect(bob.decrypt(tampered)).rejects.toThrow(AuthenticationError);
    }

    expect(JSON.stringify(await bob.snapshot())).toBe(before);
    expect(dec(await bob.decrypt(packet))).toBe("secret message for tampering test");
  });

  it("rejects a packet with a modified GCM tag", async () => {
    const { alice, bob } = await makePair();
    const packet = await alice.encrypt(enc("verify the gcm tag"));
    const before = JSON.stringify(await bob.snapshot());

    const tagStart = packet.length - TAG_LEN;
    for (let i = tagStart; i < packet.length; i++) {
      const tampered = packet.slice();
      tampered[i] = tampered[i]! ^ 0x01;
      await expect(bob.decrypt(tampered)).rejects.toThrow(AuthenticationError);
    }

    // Truncated tag (still >= MIN_PACKET_LEN = 70 bytes)
    await expect(bob.decrypt(packet.slice(0, -1))).rejects.toThrow(AuthenticationError);

    expect(JSON.stringify(await bob.snapshot())).toBe(before);
    expect(dec(await bob.decrypt(packet))).toBe("verify the gcm tag");
  });

  it("rejects a packet with a modified header field (sessionId, sender, receiver, ratchet key, PN, N)", async () => {
    // Note: packet.ts's 42-byte header carries version (0), type (1), dhPublic (2..33),
    // pn (34..37), and n (38..41). sessionId, sender, and receiver are bound via associatedData.

    // 1. sessionId, sender, receiver (bound in associatedData)
    const { sharedSecret, alicePub, bobPub, bobPriv, alice, bob } = await makePair();
    const p0 = await alice.encrypt(enc("bound context message"));

    const wrongContexts = [
      { sessionId: "sess-2", sender: "alice", receiver: "bob" },
      { sessionId: "sess-1", sender: "mallory", receiver: "bob" },
      { sessionId: "sess-1", sender: "alice", receiver: "charlie" },
    ];
    for (const ctx of wrongContexts) {
      const otherBob = await DoubleRatchet.responder({
        sharedSecret: sharedSecret.slice(),
        ownKeyPair: { publicKey: bobPub.slice(), privateKey: bobPriv.slice() },
        remotePublicKey: alicePub.slice(),
        associatedData: encodeSessionAd(ctx),
      });
      await expect(otherBob.decrypt(p0)).rejects.toThrow(AuthenticationError);
    }

    // 2. Modified version / type bytes (pre-crypto framing rejection)
    const badVersion = p0.slice();
    badVersion[0] = 0x02;
    await expect(bob.decrypt(badVersion)).rejects.toThrow(PacketFormatError);

    const badType = p0.slice();
    badType[1] = 0x09;
    await expect(bob.decrypt(badType)).rejects.toThrow(PacketFormatError);

    // 3. Modified ratchet public key (bytes 2..33)
    const flippedDh = p0.slice();
    flippedDh[2] = flippedDh[2]! ^ 0x01;
    await expect(bob.decrypt(flippedDh)).rejects.toThrow(AuthenticationError);

    const replacedDh = p0.slice();
    replacedDh.set((await generateKeyPair()).publicKey, 2);
    await expect(bob.decrypt(replacedDh)).rejects.toThrow(AuthenticationError);

    // 4. Modified N on a new ratchet key (bytes 38..41: n = 0 -> 1)
    const badNNewDh = p0.slice();
    writeU32BE(badNNewDh, 38, 1);
    await expect(bob.decrypt(badNNewDh)).rejects.toThrow(StateError);

    // 5. Modified PN on a new ratchet key (bytes 34..37: pn = 0 -> 1)
    // Throws StateError if `header.pn !== s.nr` check is enabled, otherwise AuthenticationError.
    const badPnNewDh = p0.slice();
    badPnNewDh[37] = badPnNewDh[37]! ^ 0x01;
    const pnNewDhErr = await expectRejection(bob.decrypt(badPnNewDh));
    expect(pnNewDhErr instanceof StateError || pnNewDhErr instanceof AuthenticationError).toBe(true);

    // Accept genuine p0 so Bob establishes Alice's current DHr and Nr = 1
    expect(dec(await bob.decrypt(p0))).toBe("bound context message");

    // 6. Modified PN and N on the same ratchet key
    const p1 = await alice.encrypt(enc("second message"));

    const badPnSameDh = p1.slice();
    badPnSameDh[37] = badPnSameDh[37]! ^ 0x01;
    await expect(bob.decrypt(badPnSameDh)).rejects.toThrow(AuthenticationError);

    const lowNSameDh = p1.slice();
    writeU32BE(lowNSameDh, 38, 0);
    await expect(bob.decrypt(lowNSameDh)).rejects.toThrow(ReplayError);

    const highNSameDh = p1.slice();
    writeU32BE(highNSameDh, 38, 2);
    await expect(bob.decrypt(highNSameDh)).rejects.toThrow(StateError);

    // Genuine p1 still decrypts cleanly
    expect(dec(await bob.decrypt(p1))).toBe("second message");
  });
});