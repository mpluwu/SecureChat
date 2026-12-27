import { beforeAll, describe, expect, it } from "vitest";
import {
  bytesEqual,
  fromBase64,
  kdfChain,
  kdfMessage,
  kdfRoot,
  toBase64,
  toHex,
} from "../../crypto-core/src/kdf.js";
import {
  AuthenticationError,
  buildAssociatedData,
  decodePacket,
  openMessage,
} from "../../crypto-core/src/packet.js";
import {
  DoubleRatchet,
  RatchetSnapshot,
  diffieHellman,
  generateKeyPair,
} from "../../crypto-core/src/ratchet.js";

// Owner: C – PDF §8, §10
const webCrypto = (
  globalThis as unknown as {
    crypto: { getRandomValues: <T extends ArrayBufferView>(array: T) => T };
  }
).crypto;

const rand = (n: number): Uint8Array => webCrypto.getRandomValues(new Uint8Array(n));
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  for (let i = 0; i <= haystack.length - needle.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

function decodedSnapshotBytes(snap: RatchetSnapshot): Uint8Array[] {
  const fields: Array<string | null> = [
    snap.rootKey,
    snap.dhsPublic,
    snap.dhsPrivate,
    snap.dhr,
    snap.cks,
    snap.ckr,
    snap.ad,
  ];
  return fields.filter((v): v is string => v !== null).map(fromBase64);
}

describe("Experiment 08 – Forward secrecy", () => {
  const sessionAd = enc("session-forward-secrecy-08");

  let earlyRecords: Array<{ packet: Uint8Array; plaintext: string; messageKey: Uint8Array }> = [];
  let aliceSnap!: RatchetSnapshot;
  let bobSnap!: RatchetSnapshot;
  let aliceInitialSnap!: RatchetSnapshot;
  let bobInitialPub!: Uint8Array;

  let usedMessageKeys: Uint8Array[] = [];
  let usedAeadKeys: Uint8Array[] = [];
  let replacedChainKeys: Uint8Array[] = [];
  let replacedRootKeys: Uint8Array[] = [];
  let replacedDhPrivateKeys: Uint8Array[] = [];

  beforeAll(async () => {
    const sharedSecret = rand(32);
    const aliceEk = await generateKeyPair();
    const bobEk = await generateKeyPair();

    // Save copies before init zeroes caller's ownKeyPair.privateKey
    const bobEkPrivSaved = bobEk.privateKey.slice();
    bobInitialPub = bobEk.publicKey.slice();

    const alice = await DoubleRatchet.initiator({
      sharedSecret: sharedSecret.slice(),
      ownKeyPair: { publicKey: aliceEk.publicKey.slice(), privateKey: aliceEk.privateKey.slice() },
      remotePublicKey: bobEk.publicKey.slice(),
      associatedData: sessionAd.slice(),
    });
    const bob = await DoubleRatchet.responder({
      sharedSecret: sharedSecret.slice(),
      ownKeyPair: { publicKey: bobEk.publicKey.slice(), privateKey: bobEk.privateKey.slice() },
      remotePublicKey: aliceEk.publicKey.slice(),
      associatedData: sessionAd.slice(),
    });

    aliceInitialSnap = await alice.snapshot();
    const aliceCks0 = fromBase64(aliceInitialSnap.cks!);
    const aliceStep0 = await kdfChain(aliceCks0);
    const aliceStep1 = await kdfChain(aliceStep0.chainKey);

    // Record early messages before DH ratchet steps
    const pt0 = "earlier secret 0";
    const pt1 = "earlier secret 1";
    const p0 = await alice.encrypt(enc(pt0));
    const p1 = await alice.encrypt(enc(pt1));

    // Bob receives p0 and p1 (DH ratchet #1: Bob replaces EK_R with B1)
    expect(dec(await bob.decrypt(p0))).toBe(pt0);
    expect(dec(await bob.decrypt(p1))).toBe(pt1);

    const bobSnapAfterFirstTurn = await bob.snapshot();
    const bobCks1 = fromBase64(bobSnapAfterFirstTurn.cks!);
    const bobStep0 = await kdfChain(bobCks1);

    // Bob replies (DH ratchet #2 on Alice: replaces A0 with A2)
    const ptReply = "reply across dh ratchet";
    const r0 = await bob.encrypt(enc(ptReply));
    expect(dec(await alice.decrypt(r0))).toBe(ptReply);

    // Alice replies (DH ratchet #3 on Bob: replaces B1 with B2)
    const a2 = await alice.encrypt(enc("post-ratchet message"));
    expect(dec(await bob.decrypt(a2))).toBe("post-ratchet message");

    aliceSnap = await alice.snapshot();
    bobSnap = await bob.snapshot();

    earlyRecords = [
      { packet: p0, plaintext: pt0, messageKey: aliceStep0.messageKey },
      { packet: p1, plaintext: pt1, messageKey: aliceStep1.messageKey },
      { packet: r0, plaintext: ptReply, messageKey: bobStep0.messageKey },
    ];

    usedMessageKeys = [aliceStep0.messageKey, aliceStep1.messageKey, bobStep0.messageKey];
    usedAeadKeys = await Promise.all(usedMessageKeys.map(kdfMessage));
    replacedChainKeys = [aliceCks0, aliceStep0.chainKey, bobCks1];
    replacedRootKeys = [
      sharedSecret,
      fromBase64(aliceInitialSnap.rootKey),
      fromBase64(bobSnapAfterFirstTurn.rootKey),
    ];

    const aliceA0Priv = fromBase64(aliceInitialSnap.dhsPrivate);
    const bobB1Priv = fromBase64(bobSnapAfterFirstTurn.dhsPrivate);
    replacedDhPrivateKeys = [
      bobEkPrivSaved,
      bobEkPrivSaved.slice(-32),
      aliceA0Priv,
      aliceA0Priv.slice(-32),
      bobB1Priv,
      bobB1Priv.slice(-32),
    ];
  });

  it("record ciphertexts, exchange messages across a DH ratchet step, snapshot current state", () => {
    expect(earlyRecords).toHaveLength(3);
    expect(aliceSnap.dhsPublic).not.toBe(aliceInitialSnap.dhsPublic);
    expect(bobSnap.dhsPublic).not.toBe(toBase64(bobInitialPub));
    expect(JSON.parse(JSON.stringify(aliceSnap))).toEqual(aliceSnap);
    expect(JSON.parse(JSON.stringify(bobSnap))).toEqual(bobSnap);
  });

  it("an attacker with the snapshot cannot decrypt the recorded earlier messages", async () => {
    // Positive control: the saved message keys really decrypt the recorded packets
    for (const rec of earlyRecords) {
      const parsed = decodePacket(rec.packet);
      const ad = buildAssociatedData(sessionAd, parsed.headerBytes);
      expect(dec(await openMessage(rec.messageKey, parsed.nonce, parsed.ciphertext, ad))).toBe(
        rec.plaintext,
      );
    }

    // 1. Restoring either party's current snapshot cannot decrypt earlier packets
    const attackerAlice = await DoubleRatchet.restore(JSON.parse(JSON.stringify(aliceSnap)));
    const attackerBob = await DoubleRatchet.restore(JSON.parse(JSON.stringify(bobSnap)));

    for (const rec of earlyRecords) {
      await expect(attackerAlice.decrypt(rec.packet)).rejects.toThrow();
      await expect(attackerBob.decrypt(rec.packet)).rejects.toThrow();
    }

    // 2. Trying every 32-byte key (and forward KDF/DH derivations) from both snapshots fails
    const candidates: Uint8Array[] = [];
    for (const snap of [aliceSnap, bobSnap]) {
      const rk = fromBase64(snap.rootKey);
      const dhsPriv = fromBase64(snap.dhsPrivate);
      const seeds: Uint8Array[] = [rk, dhsPriv.slice(-32)];

      if (snap.cks) seeds.push(fromBase64(snap.cks));
      if (snap.ckr) seeds.push(fromBase64(snap.ckr));
      if (snap.dhr) {
        const dhr = fromBase64(snap.dhr);
        const dh = await diffieHellman(dhsPriv, dhr);
        const derived = await kdfRoot(rk, dh);
        seeds.push(dhr, dh, derived.rootKey, derived.chainKey);
      }

      for (const seed of seeds) {
        candidates.push(seed);
        let ck = seed;
        for (let step = 0; step < 5; step++) {
          const next = await kdfChain(ck);
          candidates.push(next.messageKey, next.chainKey);
          ck = next.chainKey;
        }
      }
    }

    for (const rec of earlyRecords) {
      const parsed = decodePacket(rec.packet);
      const ad = buildAssociatedData(sessionAd, parsed.headerBytes);
      for (const key of candidates) {
        await expect(openMessage(key, parsed.nonce, parsed.ciphertext, ad)).rejects.toThrow(
          AuthenticationError,
        );
      }
    }
  });

  it("the snapshot contains no used message keys or replaced DH private keys", () => {
    const secrets = [
      ...usedMessageKeys,
      ...usedAeadKeys,
      ...replacedChainKeys,
      ...replacedRootKeys,
      ...replacedDhPrivateKeys,
    ];

    for (const snap of [aliceSnap, bobSnap]) {
      const json = JSON.stringify(snap);
      const decodedFields = decodedSnapshotBytes(snap);

      // No skipped message-key cache exists in the snapshot
      expect("skipped" in snap).toBe(false);

      for (const secret of secrets) {
        expect(json.includes(toBase64(secret))).toBe(false);
        expect(json.includes(toHex(secret))).toBe(false);
        for (const fieldBytes of decodedFields) {
          expect(bytesEqual(fieldBytes, secret)).toBe(false);
          expect(containsBytes(fieldBytes, secret)).toBe(false);
        }
      }
    }
  });
});