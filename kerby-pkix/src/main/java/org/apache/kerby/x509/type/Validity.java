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

import org.apache.kerby.asn1.Asn1FieldInfo;
import org.apache.kerby.asn1.EnumType;
import org.apache.kerby.asn1.type.Asn1SequenceType;

/**
 * Certificate validity period, as defined in RFC 5280, section 4.1.
 *
 * <pre>
 * Validity ::= SEQUENCE {
 *      notBefore      Time,
 *      notAfter       Time
 * }
 * </pre>
 */
public class Validity extends Asn1SequenceType {
    protected enum ValidityField implements EnumType {
        NOT_BEFORE,
        NOT_AFTER;

        @Override
        public int getValue() {
            return ordinal();
        }

        @Override
        public String getName() {
            return name();
        }
    }

    static Asn1FieldInfo[] fieldInfos = new Asn1FieldInfo[] {
        new Asn1FieldInfo(ValidityField.NOT_BEFORE, Time.class),
        new Asn1FieldInfo(ValidityField.NOT_AFTER, Time.class)
    };

    public Validity() {
        super(fieldInfos);
    }

    public Time getNotBefore() {
        return getFieldAs(ValidityField.NOT_BEFORE, Time.class);
    }

    public void setNotBefore(Time notBefore) {
        setFieldAs(ValidityField.NOT_BEFORE, notBefore);
    }

    public Time getNotAfter() {
        return getFieldAs(ValidityField.NOT_AFTER, Time.class);
    }

    public void setNotAfter(Time notAfter) {
        setFieldAs(ValidityField.NOT_AFTER, notAfter);
    }
}
