package com.sparrowwallet.lark.trezor;

import com.sparrowwallet.lark.DeviceException;

/**
 * Exception thrown when the device does not read a packet written to it in time.
 * The packet can be written again, as a copy the device has already received is discarded as a retransmission.
 */
public class DeviceWriteTimeoutException extends DeviceException {

    public DeviceWriteTimeoutException(String message) {
        super(message);
    }
}
