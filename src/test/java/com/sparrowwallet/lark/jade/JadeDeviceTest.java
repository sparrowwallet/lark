package com.sparrowwallet.lark.jade;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.model.SimpleValue;
import com.sparrowwallet.lark.DeviceException;
import com.sparrowwallet.tern.http.client.HttpClientService;
import com.sparrowwallet.tern.http.client.HttpUsage;
import com.sparrowwallet.tern.http.client.JettyHttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.*;

public class JadeDeviceTest {
    @AfterEach
    public void tearDown() {
        SimpleValue.TRUE.removeTag();
        SimpleValue.FALSE.removeTag();
    }

    @Test
    public void testBooleansInRequests() throws Exception {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("params", Map.of("sorted", true, "other", false, "list", List.of(true, false)));
        byte[] before = JadeDevice.serialiseCborRequest(request);
        Assertions.assertEquals("a166706172616d73a3646c69737482f5f4656f74686572f466736f72746564f5", HexFormat.of().formatHex(before));

        SimpleValue.TRUE.setTag(1);
        SimpleValue.FALSE.setTag(1);
        Assertions.assertArrayEquals(before, JadeDevice.serialiseCborRequest(request));
    }

    @Test
    public void testBooleansInResponses() throws Exception {
        //True, false, null, simple(245) which shares the lower bits of true, and a list
        byte[] cbor = HexFormat.of().parseHex("a5" + "6161f5" + "6162f4" + "6163f6" + "6164f8f5" + "616583f5f4f8f5");
        Map<String, Object> result = new LinkedHashMap<>();
        JadeDevice.convertToMap((co.nstant.in.cbor.model.Map)CborDecoder.decode(cbor).getFirst(), result);
        Assertions.assertEquals(Map.of("a", true, "b", false, "c", false, "d", false, "e", List.of(true, false, false)), result);
    }

    @Test
    public void testPinServerRequestFailure() throws Exception {
        HttpClientService httpClientService = new HttpClientService() {
            @Override
            public JettyHttpClient getHttpClient(HttpUsage httpUsage) {
                throw new IllegalStateException("Request refused.");
            }
        };

        JadeDevice.HttpRequest httpRequest = new JadeDevice.HttpRequest(httpClientService);
        Map<String, Object> params = Map.of("urls", List.of("https://jadepin.example/get_pin", "http://jadepin.onion/get_pin"), "data", Map.of("data", "00"));
        DeviceException e = Assertions.assertThrows(DeviceException.class, () -> httpRequest.call(params));
        Assertions.assertEquals("Could not reach the Jade pin server: Request refused.", e.getMessage());
        Assertions.assertNull(httpRequest.call(Map.of("urls", List.of())));
    }

    @Test
    public void testPinServerRelayCheck() throws Exception {
        HttpClientService httpClientService = new HttpClientService() {
            @Override
            public JettyHttpClient getHttpClient(HttpUsage httpUsage) {
                throw new IllegalStateException("Request refused.");
            }
        };

        for(JadeState jadeState : new JadeState[] {JadeState.LOCKED, JadeState.UNINIT, JadeState.UNSAVED, null}) {
            DeviceException e = Assertions.assertThrows(DeviceException.class, () -> JadeDevice.checkPinServerRelay(httpClientService, jadeState));
            Assertions.assertEquals("Could not reach the Jade pin server: Request refused.", e.getMessage());
        }

        JadeDevice.checkPinServerRelay(httpClientService, JadeState.READY);
        JadeDevice.checkPinServerRelay(httpClientService, JadeState.TEMP);
    }
}
