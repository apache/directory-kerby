/**
 *  Licensed to the Apache Software Foundation (ASF) under one
 *  or more contributor license agreements.  See the NOTICE file
 *  distributed with this work for additional information
 *  regarding copyright ownership.  The ASF licenses this file
 *  to you under the Apache License, Version 2.0 (the
 *  "License"); you may not use this file except in compliance
 *  with the License.  You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 *  KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 *
 */
package org.apache.kerby.kerberos.kerb.codec;

import org.apache.kerby.asn1.util.HexUtil;
import org.apache.kerby.kerberos.kerb.provider.TokenDecoder;
import org.apache.kerby.kerberos.kerb.type.base.KrbToken;
import org.apache.kerby.kerberos.kerb.type.base.TokenFormat;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Proxy;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class KrbTokenCodecTest {

    @Test
    public void testUnknownFormat() {
        for (String format : new String[] {"00", "02", "7f"}) {
            assertThatThrownBy(() -> new KrbToken().decode(HexUtil.hex2bytes("300aa0030201" + format + "a103040141")))
                .as(format).isInstanceOf(IOException.class);
        }
        assertThatThrownBy(() -> new KrbToken().decode(HexUtil.hex2bytes("3005a103040141")))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testRefusedToken() {
        // The decoder returns null if it doesn't accept the token
        KrbToken token = new KrbToken() {
            @Override
            protected TokenDecoder getTokenDecoder(TokenFormat format) {
                return (TokenDecoder) Proxy.newProxyInstance(TokenDecoder.class.getClassLoader(),
                    new Class<?>[] {TokenDecoder.class}, (proxy, method, args) -> null);
            }
        };
        assertThatThrownBy(() -> token.decode(HexUtil.hex2bytes("300aa003020101a103040141")))
            .isInstanceOf(IOException.class);
    }
}
