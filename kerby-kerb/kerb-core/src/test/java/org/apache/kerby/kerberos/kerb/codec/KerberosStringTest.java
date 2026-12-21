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

import org.apache.kerby.kerberos.kerb.KrbCodec;
import org.apache.kerby.kerberos.kerb.KrbErrorCode;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.type.KerberosString;
import org.apache.kerby.kerberos.kerb.type.KerberosTime;
import org.apache.kerby.kerberos.kerb.type.base.KrbError;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class KerberosStringTest {

    @Test
    public void testDecodePrintableAscii() throws IOException {
        KerberosString value = new KerberosString();
        value.decode(generalString("host/kdc.example.com"));
        assertThat(value.getValue()).isEqualTo("host/kdc.example.com");
    }

    @Test
    public void testDecodeRejectsControlChars() {
        for (String bad : new String[] {"bob\r\nINFO forged", "bob\u0000", "bob\u007F"}) {
            KerberosString value = new KerberosString();
            assertThrows(IOException.class, () -> value.decode(generalString(bad)), bad);
        }
    }

    @Test
    public void testPrincipalNameWithControlCharIsRejected() throws Exception {
        byte[] encoded = KrbCodec.encode(new PrincipalName("bob/~host"));
        replaceMarker(encoded, (byte) '~', (byte) '\n');
        assertThrows(KrbException.class, () -> KrbCodec.decode(encoded, PrincipalName.class));
    }

    @Test
    public void testConstructorRejectsControlAndNonAsciiChars() {
        assertThrows(IllegalArgumentException.class, () -> new KerberosString("a\nb"));
        assertThrows(IllegalArgumentException.class, () -> new KerberosString("a\u0000b"));
        assertThrows(IllegalArgumentException.class, () -> new KerberosString("caf\u00e9"));
        assertThat(new KerberosString("EXAMPLE.COM").getValue()).isEqualTo("EXAMPLE.COM");
    }

    @Test
    public void testEtextIsSanitizedNotRejected() throws Exception {
        // e.g. an exception message: building the KRB-ERROR must not fail.
        KrbError error = newKrbError();
        error.setEtext("first line\nsecond caf\u00e9");
        assertThat(error.getEtext()).isEqualTo("first line?second caf?");

        KrbError decoded = KrbCodec.decode(KrbCodec.encode(error), KrbError.class);
        assertThat(decoded.getEtext()).isEqualTo("first line?second caf?");
    }

    @Test
    public void testForeignEtextWithControlCharsStillDecodes() throws Exception {
        // A peer KDC may send free-form e-text; the client must still read the error.
        KrbError error = newKrbError();
        // 0x5E ('^') is not a tag or length byte in this encoding, unlike '~' (0x7E, KRB-ERROR's tag).
        error.setEtext("first^line");
        byte[] encoded = KrbCodec.encode(error);
        replaceMarker(encoded, (byte) '^', (byte) '\n');

        KrbError decoded = KrbCodec.decode(encoded, KrbError.class);
        assertThat(decoded.getErrorCode()).isEqualTo(KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED);
        assertThat(decoded.getEtext()).isEqualTo("first\nline");
    }

    private static KrbError newKrbError() {
        KrbError error = new KrbError();
        error.setErrorCode(KrbErrorCode.KDC_ERR_PREAUTH_REQUIRED);
        error.setStime(new KerberosTime(0));
        error.setSusec(0);
        error.setRealm("EXAMPLE.COM");
        error.setSname(new PrincipalName("krbtgt/EXAMPLE.COM"));
        return error;
    }

    private static byte[] generalString(String value) {
        byte[] body = value.getBytes(StandardCharsets.ISO_8859_1);
        byte[] der = new byte[body.length + 2];
        der[0] = 0x1B; // GeneralString
        der[1] = (byte) body.length;
        System.arraycopy(body, 0, der, 2, body.length);
        return der;
    }

    // Replace the single marker byte in an encoding with the given byte.
    private static void replaceMarker(byte[] encoded, byte marker, byte replacement) {
        int found = -1;
        for (int i = 0; i < encoded.length; i++) {
            if (encoded[i] == marker) {
                assertThat(found).as("more than one marker").isEqualTo(-1);
                found = i;
            }
        }
        assertThat(found).as("marker not found").isNotEqualTo(-1);
        encoded[found] = replacement;
    }
}
