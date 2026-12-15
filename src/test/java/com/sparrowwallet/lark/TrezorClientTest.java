package com.sparrowwallet.lark;

import com.sparrowwallet.drongo.KeyDerivation;
import com.sparrowwallet.drongo.KeyPurpose;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.address.Address;
import com.sparrowwallet.drongo.policy.Policy;
import com.sparrowwallet.drongo.policy.PolicyType;
import com.sparrowwallet.drongo.protocol.Script;
import com.sparrowwallet.drongo.protocol.ScriptType;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.Transaction;
import com.sparrowwallet.drongo.psbt.PSBT;
import com.sparrowwallet.drongo.wallet.*;
import com.sparrowwallet.lark.trezor.CapturingTrezorDevice;
import com.sparrowwallet.lark.trezor.generated.TrezorMessageBitcoin;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;

public class TrezorClientTest {
    @Test
    public void testChangeFollowsSigningAccount() throws Exception {
        assertChangeFollowsSigningAccount(ScriptType.P2WSH, TrezorMessageBitcoin.OutputScriptType.PAYTOWITNESS);
        assertChangeFollowsSigningAccount(ScriptType.P2SH_P2WSH, TrezorMessageBitcoin.OutputScriptType.PAYTOP2SHWITNESS);
    }

    @Test
    public void testChangeWithOneKeystoreOnDevice() throws Exception {
        Wallet wallet = buildMultisig(ScriptType.P2WSH, false);
        PSBT psbt = createSpendWithChange(wallet);
        KeyDerivation keyDerivation = wallet.getKeystores().getFirst().getKeyDerivation();

        CapturingTrezorDevice trezorDevice = new CapturingTrezorDevice();
        TrezorClient.signTransaction(trezorDevice, psbt, keyDerivation.getMasterFingerprint());

        Assertions.assertEquals(1, trezorDevice.getPasses().size());
        List<Integer> accountPath = keyDerivation.getDerivation().stream().map(childNumber -> childNumber.i()).toList();
        TrezorMessageBitcoin.TxOutput change = trezorDevice.getPasses().getFirst().outputs().stream().filter(output -> output.getAddressNCount() > 0).findFirst().orElseThrow();
        Assertions.assertEquals(accountPath.size() + 2, change.getAddressNCount());
        Assertions.assertEquals(accountPath, change.getAddressNList().subList(0, accountPath.size()));
        Assertions.assertEquals(TrezorMessageBitcoin.OutputScriptType.PAYTOWITNESS, change.getScriptType());
    }

    private void assertChangeFollowsSigningAccount(ScriptType scriptType, TrezorMessageBitcoin.OutputScriptType changeScriptType) throws Exception {
        Wallet wallet = buildMultisig(scriptType, true);
        PSBT psbt = createSpendWithChange(wallet);
        String masterFingerprint = wallet.getKeystores().getFirst().getKeyDerivation().getMasterFingerprint();

        CapturingTrezorDevice trezorDevice = new CapturingTrezorDevice();
        TrezorClient.signTransaction(trezorDevice, psbt, masterFingerprint);

        List<CapturingTrezorDevice.Pass> passes = trezorDevice.getPasses();
        Assertions.assertEquals(2, passes.size(), scriptType + ": each account of the device signs in its own pass");

        for(int i = 0; i < passes.size(); i++) {
            CapturingTrezorDevice.Pass pass = passes.get(i);
            List<Integer> inputPath = pass.inputs().getFirst().getAddressNList();
            List<Integer> accountPath = wallet.getKeystores().get(i).getKeyDerivation().getDerivation().stream().map(childNumber -> childNumber.i()).toList();
            Assertions.assertEquals(accountPath, inputPath.subList(0, inputPath.size() - 2), scriptType + " pass " + (i + 1) + ": inputs sign with keystore " + (i + 1));

            List<TrezorMessageBitcoin.TxOutput> changeOutputs = pass.outputs().stream().filter(output -> output.getAddressNCount() > 0).toList();
            Assertions.assertEquals(1, changeOutputs.size(), scriptType + " pass " + (i + 1) + ": one output is change");
            TrezorMessageBitcoin.TxOutput change = changeOutputs.getFirst();
            Assertions.assertEquals(inputPath.size(), change.getAddressNCount(), scriptType + " pass " + (i + 1) + ": change has a single path");
            Assertions.assertEquals(accountPath, change.getAddressNList().subList(0, change.getAddressNCount() - 2),
                    scriptType + " pass " + (i + 1) + ": change is on the account the inputs sign with");
            Assertions.assertEquals(changeScriptType, change.getScriptType(), scriptType + " pass " + (i + 1));
        }
    }

    private Wallet buildMultisig(ScriptType scriptType, boolean sameDevice) throws Exception {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.MULTI_HD);
        wallet.setScriptType(scriptType);

        for(int i = 0; i < 2; i++) {
            DeterministicSeed seed = new DeterministicSeed(Utils.hexToBytes(String.format("%032x", sameDevice ? 1 : i + 1)), "", 0);
            Keystore keystore = Keystore.fromSeed(seed, PolicyType.MULTI_HD, scriptType.getDefaultDerivation(sameDevice ? i : 0));
            keystore.setLabel("Keystore " + (i + 1));
            wallet.getKeystores().add(keystore);
        }

        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.MULTI_HD, scriptType, wallet.getKeystores(), 2));
        wallet.setStoredBlockHeight(800006);
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(0);

        return wallet;
    }

    private PSBT createSpendWithChange(Wallet wallet) throws Exception {
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.ZERO_HASH, 0, new Script(new byte[0]));
        funding.addOutput(1_000_000L, wallet.getAddress(addressNode));
        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 800000, new Date(), 0L, funding)));
        addressNode.getTransactionOutputs().add(new BlockTransactionHashIndex(funding.getTxId(), 800000, new Date(), 0L, 0, 1_000_000L));

        Payment payment = new Payment(Address.fromString("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "Payment", 100_000L, false);
        TransactionParameters params = new TransactionParameters(List.of(new PriorityUtxoSelector(800006)), Collections.emptyList(), List.of(payment), Collections.emptyList(),
                Collections.emptySet(), 10.0d, 1.0d, 1.0d, null, 800006, false, false, true);
        WalletTransaction walletTransaction = wallet.createWalletTransaction(params);
        Assertions.assertEquals(2, walletTransaction.getTransaction().getOutputs().size(), "The spend must have change");

        return walletTransaction.createPSBT();
    }
}
