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
package org.apache.kerby.kerberos.kerb.type;

import org.apache.kerby.asn1.type.Asn1GeneralString;

import java.io.IOException;

/**
 * The Kerberos String, as defined in RFC 4120. It restricts the set of chars that
 * can be used to printable ASCII [0x20..0x7E]
 * 
 * <pre>
 * KerberosString  ::= GeneralString -- (IA5String)
 * </pre>
 * 
 * @author <a href="mailto:dev@directory.apache.org">Apache Directory Project</a>
 */
public class KerberosString extends Asn1GeneralString {
    /**
     * Creates a new KerberosString
     */
    public KerberosString() {
        super();
    }

    /**
     * Creates a new KerberosString with an initial value
     * 
     * @param value The String to store in the KerberosString
     */
    public KerberosString(String value) {
        super(value);

        String error = checkValue(value);
        if (error != null) {
            throw new IllegalArgumentException(error + ": " + value);
        }
    }

    /**
     * Rejects control characters in a decoded value. They are never valid in
     * Kerberos names, realms or salts, and would otherwise reach logs and
     * backends (e.g. CR/LF log injection from an unauthenticated request).
     * Non-ASCII bytes are already replaced with U+FFFD by the US-ASCII decoder.
     */
    @Override
    protected void toValue() throws IOException {
        super.toValue();
        String value = getValue();
        if (value != null) {
            for (int i = 0; i < value.length(); i++) {
                if (isControl(value.charAt(i))) {
                    throw new IOException("KerberosString contains control chars");
                }
            }
        }
    }

    private static String checkValue(String value) {
        if (value != null) {
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if ((c & 0xFF80) != 0x0000) {
                    return "The value contains non ASCII chars";
                }
                if (isControl(c)) {
                    return "The value contains control chars";
                }
            }
        }
        return null;
    }

    private static boolean isControl(char c) {
        return c < 0x20 || c == 0x7F;
    }
}
