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

import org.apache.kerby.asn1.parse.Asn1Container;
import org.apache.kerby.asn1.parse.Asn1ParseResult;
import org.apache.kerby.asn1.type.Asn1OctetString;
import org.apache.kerby.asn1.util.HexUtil;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests BER headers that are longer than necessary.
 */
public class Asn1LongFormTest {

    @Test
    public void testLongFormLength() throws IOException {
        for (String value : new String[] {"0403414243", "048103414243", "04820003414243", "0483000003414243",
            "048400000003414243"}) {
            assertThat(parse(sequence(value + "0c0141"))).as(value).isEqualTo("16{4=414243 12=41 }");
            assertThat(parse(sequence("0c0141" + value))).as(value).isEqualTo("16{12=41 4=414243 }");
        }
    }

    @Test
    public void testLongFormTag() throws IOException {
        assertThat(parse(sequence("1f0403414243" + "0c0141"))).isEqualTo("16{4=414243 12=41 }");
        assertThat(parse(sequence("3f1003020101" + "020102"))).isEqualTo("16{16{2=01 } 2=02 }");
    }

    @Test
    public void testValueIsNotParsedAsElement() throws IOException {
        // The value ends with an encoded integer
        String expected = "16{4=4102020007 12=41 }";
        assertThat(parse(sequence("04054102020007" + "0c0141"))).isEqualTo(expected);
        assertThat(parse(sequence("0484000000054102020007" + "0c0141"))).isEqualTo(expected);
    }

    @Test
    public void testNestedContainers() throws IOException {
        assertThat(parse(sequence("30820006" + "048103414243" + "020103"))).isEqualTo("16{16{4=414243 } 2=03 }");
    }

    @Test
    public void testIndefiniteLength() throws IOException {
        assertThat(parse("3080" + "048103414243" + "020103" + "0000")).isEqualTo("16{4=414243 2=03 0= }");
        assertThat(parse(sequence("3080" + "048103414243" + "0000" + "020103")))
            .isEqualTo("16{16{4=414243 0= } 2=03 }");

        Asn1OctetString octetString = new Asn1OctetString();
        octetString.decode(HexUtil.hex2bytes("2480" + "0481024142" + "040143" + "0000"));
        assertThat(octetString.getValue()).isEqualTo(new byte[] {0x41, 0x42, 0x43});
    }

    private static String sequence(String body) {
        return String.format("30%02x", body.length() / 2) + body;
    }

    private static String parse(String hex) throws IOException {
        return toString(Asn1.parse(HexUtil.hex2bytes(hex)));
    }

    static String toString(Asn1ParseResult result) {
        if (!(result instanceof Asn1Container)) {
            return result.tag().tagNo() + "=" + HexUtil.bytesToHex(result.readBodyBytes());
        }
        StringBuilder children = new StringBuilder();
        for (Asn1ParseResult child : ((Asn1Container) result).getChildren()) {
            children.append(toString(child)).append(' ');
        }
        return result.tag().tagNo() + "{" + children + "}";
    }
}
