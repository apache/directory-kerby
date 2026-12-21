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
package org.apache.kerby.cms;

import org.apache.kerby.asn1.type.Asn1ObjectIdentifier;
import org.apache.kerby.asn1.util.HexUtil;
import org.apache.kerby.x509.type.Certificate;
import org.apache.kerby.x509.type.Extension;
import org.apache.kerby.x509.type.IssuingDistributionPoint;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.*;

public class ExtensionTest extends CmsTestBase {

    @Test
    public void testUnsetCritical() throws IOException {
        Extension extension = new Extension();
        extension.setExtnId(new Asn1ObjectIdentifier("1.3.6.1.5.2.3.1"));
        extension.setExtnValue("value".getBytes());
        extension.setCritical(false);
        byte[] encodedBytes = extension.encode();
        Extension decodedExtension = new Extension();
        decodedExtension.decode(encodedBytes);
        assertThat(decodedExtension.getCritical()).isFalse();
    }

    @Test
    public void testNonCriticalIsNotEncoded() throws IOException {
        // DER forbids encoding a DEFAULT value, so critical FALSE must be omitted.
        Extension extension = new Extension();
        extension.setExtnId(new Asn1ObjectIdentifier("1.3.6.1.5.2.3.1"));
        extension.setCritical(true);
        extension.setCritical(false);
        extension.setExtnValue(new byte[] {0x05, 0x00});
        // SEQUENCE { OID 1.3.6.1.5.2.3.1, OCTET STRING 0500 }
        assertThat(extension.encode()).isEqualTo(
                HexUtil.hex2bytesFriendly("30 0D 06 07 2B 06 01 05 02 03 01 04 02 05 00"));
    }

    @Test
    public void testAbsentCriticalDecodesAsFalse() throws IOException {
        // SEQUENCE { OID 1.3.6.1.5.2.3.1, OCTET STRING 0500 }, no critical field
        Extension extension = new Extension();
        extension.decode(HexUtil.hex2bytesFriendly("30 0D 06 07 2B 06 01 05 02 03 01 04 02 05 00"));
        assertThat(extension.getCritical()).isFalse();
        assertThat(extension.getExtnValue()).containsExactly(0x05, 0x00);
    }

    @Test
    public void testCertificateExtensionsCriticality() throws IOException {
        // Real-world certificate: all three extensions are non-critical (field absent).
        Certificate certificate = new Certificate();
        certificate.decode(readDataFile("/certificate1.txt"));
        List<Extension> extensions = certificate.getTBSCertificate().getExtensions().getElements();
        assertThat(extensions).hasSize(3);
        for (Extension extension : extensions) {
            assertThat(extension.getCritical()).isFalse();
        }
    }

    @Test
    public void testIssuingDistributionPointDefaults() throws IOException {
        IssuingDistributionPoint idp = new IssuingDistributionPoint();
        assertThat(idp.getOnlyContainsUserCerts()).isFalse();
        assertThat(idp.getOnlyContainsCACerts()).isFalse();
        assertThat(idp.getIndirectCRL()).isFalse();
        assertThat(idp.getOnlyContainsAttributeCerts()).isFalse();

        idp.setIndirectCrl(true);
        assertThat(idp.getIndirectCRL()).isTrue();
        idp.setIndirectCrl(false);
        assertThat(idp.getIndirectCRL()).isFalse();
        // All booleans at their DEFAULT: nothing but the empty SEQUENCE is encoded.
        assertThat(idp.encode()).isEqualTo(new byte[] {0x30, 0x00});
    }

    @Test
    public void testSetCritical() throws IOException {
        Extension extension = new Extension();
        extension.setCritical(true);
        extension.setExtnId(new Asn1ObjectIdentifier("1.3.6.1.5.2.3.1"));
        extension.setExtnValue("value".getBytes());
        byte[] encodedBytes = extension.encode();
        Extension decodedExtension = new Extension();
        decodedExtension.decode(encodedBytes);
        assertThat(decodedExtension.getCritical()).isTrue();
    }
}
