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
package org.apache.kerby.x509.type;

import org.apache.kerby.asn1.EnumType;
import org.apache.kerby.asn1.type.Asn1Flags;

import java.io.IOException;

/**
 *
 * <pre>
 * ReasonFlags ::= BIT STRING {
 *      unused                  (0),
 *      keyCompromise           (1),
 *      cACompromise            (2),
 *      affiliationChanged      (3),
 *      superseded              (4),
 *      cessationOfOperation    (5),
 *      certificateHold         (6),
 *      privilegeWithdrawn      (7),
 *      aACompromise            (8)
 * }
 * </pre>
 */

enum ReasonFlagsEnum implements EnumType {
    UNUSED,
    KEY_COMPROMISE,
    CA_COMPROMISE,
    AFFILIATION_CHANGED,
    SUPERSEDED,
    CESSATION_OF_OPERATION,
    CERTIFICATE_HOLD,
    PRIVILEGE_WITH_DRAWN,
    AA_COMPROMISE;

    @Override
    public int getValue() {
        return ordinal();
    }

    @Override
    public String getName() {
        return name();
    }
}

public class ReasonFlags extends Asn1Flags {
    private static final int MAX_BYTES = 4;

    @Override
    public void setValue(byte[] value) {
        super.setValue(value);
        toBytes();
    }

    @Override
    protected int encodingBodyLength() {
        return getBytes().length;
    }

    /**
     * Unlike the Kerberos flags, these are encoded without the zero bits at the end.
     */
    @Override
    protected void toBytes() {
        int bits = Integer.SIZE - Integer.numberOfTrailingZeros(getFlags());
        int length = (bits + 7) / 8;
        byte[] bytes = new byte[length + 1];
        bytes[0] = (byte) (length * 8 - bits);
        System.arraycopy(getValue(), 0, bytes, 1, length);
        setBytes(bytes);
    }

    @Override
    protected void toValue() throws IOException {
        byte[] bytes = getBytes();
        int length = bytes.length - 1;
        int padding = bytes[0];
        if (length > MAX_BYTES || padding < 0 || padding > 7 || length == 0 && padding != 0) {
            throw new IOException("Bad bitstring for reason flags");
        }

        byte[] value = new byte[MAX_BYTES];
        System.arraycopy(bytes, 1, value, 0, length);
        if (length > 0) {
            value[length - 1] &= (byte) (0xFF << padding);
        }
        setValue(value);
    }
}
