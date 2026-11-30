package com.sparrowwallet.lark.trezor.thp;

import com.sparrowwallet.lark.DeviceException;
import com.sparrowwallet.lark.noise.NamedProtocolHandshakeBuilder;
import com.sparrowwallet.lark.noise.NoiseHandshake;
import com.sparrowwallet.lark.trezor.CredentialMatcher;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class HandshakeStateMachineTest {
    private static final byte[] PROLOGUE = new byte[] {0x01, 0x02, 0x03};
    private static final byte[] CREDENTIAL = new byte[] {0x04, 0x05, 0x06};

    @Test
    public void testPairingStateWithCredential() throws Exception {
        for(HandshakeMessages.PairingState pairingState : HandshakeMessages.PairingState.values()) {
            assertEquals(pairingState, executeHandshake(CREDENTIAL, pairingState));
        }
    }

    @Test
    public void testPairingStateWithoutCredential() throws Exception {
        assertEquals(HandshakeMessages.PairingState.UNPAIRED, executeHandshake(null, HandshakeMessages.PairingState.UNPAIRED));
        assertThrows(DeviceException.class, () -> executeHandshake(null, HandshakeMessages.PairingState.PAIRED));
        assertThrows(DeviceException.class, () -> executeHandshake(null, HandshakeMessages.PairingState.PAIRED_AUTOCONNECT));
    }

    private HandshakeMessages.PairingState executeHandshake(byte[] credentialBlob, HandshakeMessages.PairingState pairingState) throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("X25519");
        KeyPair hostKeyPair = keyPairGenerator.generateKeyPair();
        NoiseHandshake device = new NamedProtocolHandshakeBuilder("Noise_XX_25519_AESGCM_SHA256", NoiseHandshake.Role.RESPONDER)
                .setPrologue(PROLOGUE)
                .setLocalStaticKeyPair(keyPairGenerator.generateKeyPair())
                .build();

        byte[] encodedHostKey = hostKeyPair.getPrivate().getEncoded();
        byte[] hostPrivateKey = Arrays.copyOfRange(encodedHostKey, encodedHostKey.length - 32, encodedHostKey.length);

        HandshakeStateMachine stateMachine = new HandshakeStateMachine(PROLOGUE, hostKeyPair, null, true);
        HandshakeStateMachine.Result result = stateMachine.executeHandshake(new HandshakeStateMachine.MessageExchange() {
            @Override
            public byte[] exchangeInitiation(byte[] request) throws DeviceException {
                try {
                    device.readMessage(request);
                    return device.writeMessage((byte[])null);
                } catch(Exception e) {
                    throw new IllegalStateException(e);
                }
            }

            @Override
            public CredentialMatcher.StoredCredential findCredential(CredentialMatcher.TrezorPublicKeys trezorKeys) {
                return credentialBlob == null ? null : new CredentialMatcher.StoredCredential(trezorKeys.staticMasked, hostPrivateKey, credentialBlob);
            }

            @Override
            public HandshakeStateMachine.CompletionResponse exchangeCompletion(byte[] request) throws DeviceException {
                try {
                    device.readMessage(request);
                    byte[] state = new byte[] {(byte)pairingState.ordinal()};
                    return new HandshakeStateMachine.CompletionResponse(1, device.toTransport().writeMessage(state));
                } catch(Exception e) {
                    throw new IllegalStateException(e);
                }
            }
        });

        return result.pairingState;
    }
}
