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
package org.apache.kerby.asn1;

import org.apache.kerby.asn1.type.Asn1Any;
import org.apache.kerby.asn1.type.Asn1BitString;
import org.apache.kerby.asn1.type.Asn1Boolean;
import org.apache.kerby.asn1.type.Asn1Flags;
import org.apache.kerby.asn1.type.Asn1GeneralizedTime;
import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.asn1.type.Asn1ObjectIdentifier;
import org.apache.kerby.asn1.type.Asn1SequenceType;
import org.apache.kerby.asn1.type.Asn1Type;
import org.apache.kerby.asn1.type.Asn1UtcTime;
import org.apache.kerby.asn1.util.HexUtil;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class Asn1MalformedInputTest {

    @Test
    public void testParseTruncatedLongFormLengthThrowsIoException() {
        byte[] truncatedLength = new byte[] {
            0x30, (byte) 0x82, 0x01
        };

        assertThatThrownBy(() -> Asn1.parse(truncatedLength))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("Unexpected end of ASN.1 data");
    }

    @Test
    public void testDecodeOversizedPrimitiveLengthThrowsIoException() {
        byte[] oversizedOctetString = new byte[] {
            0x04, (byte) 0x84, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff
        };

        assertThatThrownBy(() -> Asn1.decode(oversizedOctetString))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("extends beyond available data");
    }

    @Test
    public void testParseIndefiniteLengthContainerWithoutEocThrowsIoException() {
        byte[] missingEoc = new byte[] {
            0x30, (byte) 0x80,
            0x02, 0x01, 0x05
        };

        assertThatThrownBy(() -> Asn1.parse(missingEoc))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("missing EOC terminator");
    }

    @Test
    public void testParseDeepNestingShouldFailFastWithIoExceptionAfterDepthLimitFix() {
        byte[] deeplyNested = buildDeeplyNestedIndefiniteSequence(10000);

        assertThatThrownBy(() -> Asn1.parse(deeplyNested))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("depth")
            .hasMessageContaining("maximum allowed");
    }

    @Test
    public void testParseChildPrimitiveLengthEscapesParentBoundaryShouldThrowIoException() {
        byte[] escapedChild = new byte[] {
            0x30, 0x03,
            0x04, 0x05,
            0x41, 0x41, 0x41, 0x41, 0x41
        };

        assertThatThrownBy(() -> Asn1.parse(escapedChild))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testParseChildConstructedLengthEscapesParentBoundaryShouldThrowIoException() {
        byte[] escapedConstructedChild = new byte[] {
            0x30, 0x04,
            0x30, 0x06,
            0x02, 0x01, 0x01,
            0x02, 0x01, 0x01
        };

        assertThatThrownBy(() -> Asn1.parse(escapedConstructedChild))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testParseHighTagWithUnterminatedContinuationShouldThrowIoException()  {
        byte[] malformedHighTag = new byte[] {
            0x1f,
            (byte) 0x81,
            (byte) 0x80,
            0x00
        };

        assertThatThrownBy(() -> Asn1.parse(malformedHighTag))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testParseHighTagWithLongContinuationChainShouldThrowIoException() {
        byte[] malformedHighTag = new byte[] {
            0x1f,
            (byte) 0x81,
            (byte) 0x80,
            (byte) 0x80,
            (byte) 0x80,
            (byte) 0x80,
            (byte) 0x80,
            0x01,
            0x00
        };

        assertThatThrownBy(() -> Asn1.parse(malformedHighTag))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testParseEocInsideDefiniteContainerShouldThrowIoException() {
        byte[] definiteWithEmbeddedEoc = new byte[] {
            0x30, 0x05,
            0x00, 0x00,
            0x02, 0x01, 0x01
        };

        assertThatThrownBy(() -> Asn1.parse(definiteWithEmbeddedEoc))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testParseDefiniteContainerMustNotUseEocAsTerminator() {
        byte[] definiteWithEarlyEoc = new byte[] {
            0x30, 0x08,
            0x30, 0x03,
            0x02, 0x01, 0x01,
            0x00, 0x00,
            0x05
        };

        assertThatThrownBy(() -> Asn1.parse(definiteWithEarlyEoc))
            .isInstanceOf(IOException.class);
    }

    @Test
    public void testTaggedDecodeExplicitWrapperWithoutInnerValueShouldThrowIoException() {
        byte[] emptyExplicitWrapper = new byte[] {
            (byte) 0xA0, 0x00
        };

        Asn1Integer value = new Asn1Integer();
        TaggingOption taggingOption = TaggingOption.newExplicitContextSpecific(0);

        assertThatThrownBy(() -> value.taggedDecode(emptyExplicitWrapper, taggingOption))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("exactly one inner value");
    }

    @Test
    public void testTaggedAnyDecodeExplicitWrapperWithMultipleInnerValuesShouldThrowIoException() {
        byte[] multipleInnerValues = new byte[] {
            (byte) 0xA0, 0x06,
            0x02, 0x01, 0x01,
            0x02, 0x01, 0x02
        };

        Asn1Any any = new Asn1Any();
        any.setDecodeInfo(new Asn1FieldInfo(TestFields.F0, 0, Asn1Any.class, false));

        assertThatThrownBy(() -> any.decode(multipleInnerValues))
            .isInstanceOf(IOException.class)
            .hasMessageContaining("exactly one inner value");
    }

    @Test
    public void testNoData() {
        assertMalformed(new Asn1Integer(), "");
        assertThatThrownBy(() -> Asn1.decode(new byte[0])).isInstanceOf(IOException.class);
    }

    @Test
    public void testEmptyPrimitives() {
        assertMalformed(new Asn1Integer(), "0200");
        assertMalformed(new Asn1Boolean(), "0100");
        assertMalformed(new Asn1BitString(), "0300");
        assertMalformed(new Asn1Flags(), "0300");
        assertMalformed(new Asn1ObjectIdentifier(), "0600");
        assertMalformed(new Asn1UtcTime(), "1700");
        assertMalformed(new Asn1GeneralizedTime(), "1800");
    }

    @Test
    public void testFlagsWithBadLength() {
        for (String flags : new String[] {"030100", "03020040", "030400000000", "0306000000000000", "03050100000000"}) {
            assertMalformed(new Asn1Flags(), flags);
        }
    }

    @Test
    public void testObjectIdentifierWithIncompleteComponent() {
        assertMalformed(new Asn1ObjectIdentifier(), "060181");
        assertMalformed(new Asn1ObjectIdentifier(), "06022a86");
        assertMalformed(new Asn1ObjectIdentifier(), "06032a8686");
    }

    @Test
    public void testBadTimes() {
        for (String time : new String[] {"2026", "20260101", "2026010100000Z", "2026010100.5Z",
            "20260101000000+01", "aaaaaaaaaaaaaaZ"}) {
            assertMalformed(new Asn1GeneralizedTime(), string(0x18, time));
        }
        for (String time : new String[] {"26", "2601010", "26010100000000Z", "aaaaaaaaaaaaZ"}) {
            assertMalformed(new Asn1UtcTime(), string(0x17, time));
        }
    }

    @Test
    public void testTaggedAnyWithPrimitiveTag() {
        Asn1Any any = new Asn1Any();
        any.setDecodeInfo(new Asn1FieldInfo(TestFields.F0, 0, Asn1Any.class, false));
        assertMalformed(any, "800101");
    }

    @Test
    public void testUnusedField() {
        Asn1FieldInfo[] fields = {new ExplicitField(TestFields.F0, null)};
        assertMalformed(new Asn1SequenceType(fields) { }, "3005a003020101");
    }

    static void assertMalformed(Asn1Type value, String hex) {
        assertThatThrownBy(() -> value.decode(HexUtil.hex2bytes(hex))).as(hex).isInstanceOf(IOException.class);
    }

    private static String string(int tag, String value) {
        return String.format("%02x%02x", tag, value.length())
            + HexUtil.bytesToHex(value.getBytes(StandardCharsets.US_ASCII));
    }

    private enum TestFields implements EnumType {
        F0(0);

        private final int value;

        TestFields(int value) {
            this.value = value;
        }

        @Override
        public int getValue() {
            return value;
        }

        @Override
        public String getName() {
            return name();
        }
    }

    private static byte[] buildDeeplyNestedIndefiniteSequence(int depth) {
        byte[] integerOne = new byte[] {0x02, 0x01, 0x01};
        byte[] encoded = new byte[depth * 4 + integerOne.length];
        int pos = 0;

        for (int i = 0; i < depth; i++) {
            encoded[pos++] = 0x30;
            encoded[pos++] = (byte) 0x80;
        }

        System.arraycopy(integerOne, 0, encoded, pos, integerOne.length);
        pos += integerOne.length;

        for (int i = 0; i < depth; i++) {
            encoded[pos++] = 0x00;
            encoded[pos++] = 0x00;
        }

        return encoded;
    }
}
