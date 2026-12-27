import { describe, expect, it } from "vitest";
import {
  DoubleRatchet,
  PeerKeyStore,
  generateIdentityKeyPair,
  handleFinish,
  handleInit,
  handleResponse,
  startHandshake,
  generateKeyPair,
} from "@securechat/crypto-core";
import type { HandshakeContext } from "@securechat/crypto-core";

// Owner: A (end-to-end test using B's handshake and C's ratchet) – PDF §10
describe("Experiment 01 – Normal operation", () => {
  it("completes identity verification, the 3-message handshake, and bidirectional ratchet messages", async () => {
    const alice = generateIdentityKeyPair();
    const bob = generateIdentityKeyPair();
    const alicePeers = new PeerKeyStore();
    const bobPeers = new PeerKeyStore();
    alicePeers.observe("bob", bob.publicKey);
    bobPeers.observe("alice", alice.publicKey);
    alicePeers.markVerified("bob", bob.publicKey);
    bobPeers.markVerified("alice", alice.publicKey);

    const conversationId = "experiment-01";
    const aliceContext: HandshakeContext = {
      conversationId,
      selfId: "alice",
      identity: alice,
      peers: alicePeers,
    };
    const bobContext: HandshakeContext = {
      conversationId,
      selfId: "bob",
      identity: bob,
      peers: bobPeers,
    };

    const first = startHandshake(aliceContext, "bob");
    const second = handleInit(bobContext, "alice", first.message);
    const third = handleResponse(first.state, second.message);
    const resultBob = handleFinish(second.state, third.message);
    expect(third.result.selfId).toBe("alice");
    expect(resultBob.selfId).toBe("bob");

    const initiatorRatchetKey = await generateKeyPair();
    const responderRatchetKey = await generateKeyPair();
    const aliceRatchet = await DoubleRatchet.initiator({
      sharedSecret: third.result.rootKey,
      ownKeyPair: initiatorRatchetKey,
      remotePublicKey: responderRatchetKey.publicKey,
      associatedData: third.result.transcriptHash,
    });
    const bobRatchet = await DoubleRatchet.responder({
      sharedSecret: resultBob.rootKey,
      ownKeyPair: responderRatchetKey,
      remotePublicKey: initiatorRatchetKey.publicKey,
      associatedData: resultBob.transcriptHash,
    });

    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const firstCipher = await aliceRatchet.encrypt(encoder.encode("hello from alice"));
    const firstPlain = await bobRatchet.decrypt(firstCipher);
    expect(decoder.decode(firstPlain)).toBe("hello from alice");

    const secondCipher = await bobRatchet.encrypt(encoder.encode("hello from bob"));
    const secondPlain = await aliceRatchet.decrypt(secondCipher);
    expect(decoder.decode(secondPlain)).toBe("hello from bob");

    await aliceRatchet.destroy();
    await bobRatchet.destroy();
  });
});
