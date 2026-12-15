package com.sparrowwallet.lark.trezor;

import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.TransactionSignature;
import com.sparrowwallet.lark.trezor.generated.TrezorMessageBitcoin;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class CapturingTrezorDevice extends TrezorDevice {
    private final List<Pass> passes = new ArrayList<>();

    public CapturingTrezorDevice() {
        super((Protocol)null, null, TrezorModel.T3T1);
    }

    @Override
    public List<TransactionSignature> signTx(Network network, List<TrezorMessageBitcoin.TxInput> inputs, List<TrezorMessageBitcoin.TxOutput> outputs,
                                             Map<Sha256Hash, PrevTx> prevTxs, long version, long locktime) {
        passes.add(new Pass(List.copyOf(inputs), List.copyOf(outputs)));
        return inputs.stream().map(input -> TransactionSignature.dummy(TransactionSignature.Type.ECDSA)).toList();
    }

    public List<Pass> getPasses() {
        return passes;
    }

    public record Pass(List<TrezorMessageBitcoin.TxInput> inputs, List<TrezorMessageBitcoin.TxOutput> outputs) {}
}
