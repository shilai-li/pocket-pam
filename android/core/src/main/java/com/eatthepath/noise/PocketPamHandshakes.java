package com.eatthepath.noise;

import com.eatthepath.noise.component.NoiseCipher;
import com.eatthepath.noise.component.NoiseHash;
import com.eatthepath.noise.component.NoiseKeyAgreement;

import java.security.KeyPair;
import java.security.PublicKey;
import java.util.List;

/**
 * Access to java-noise's package-private NoiseHandshake constructor, so the
 * PocketPAM initiator can use its own X25519 key agreement (Android Keystore
 * static keys and the all-zero check, docs/protocol_v2.md §5.2) and, in
 * tests only, a fixed ephemeral key. The same construction the device probe
 * measured for A3.
 */
public final class PocketPamHandshakes {

    private PocketPamHandshakes() {
    }

    /** Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s as the initiator. A null
     *  localEphemeral draws a fresh one. */
    public static NoiseHandshake ikpsk2Initiator(final NoiseKeyAgreement keyAgreement,
                                                 final byte[] prologue,
                                                 final KeyPair localStatic,
                                                 final KeyPair localEphemeral,
                                                 final PublicKey remoteStatic,
                                                 final byte[] psk) throws Exception {
        return new NoiseHandshake(
                NoiseHandshake.Role.INITIATOR,
                HandshakePattern.getInstance("IKpsk2"),
                keyAgreement,
                NoiseCipher.getInstance("ChaChaPoly"),
                NoiseHash.getInstance("BLAKE2s"),
                prologue,
                localStatic,
                localEphemeral,
                remoteStatic,
                null,
                List.of(psk));
    }
}
