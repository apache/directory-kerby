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
import org.apache.kerby.asn1.type.Asn1Boolean;
import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.asn1.type.Asn1SequenceType;

import java.math.BigInteger;

/**
 * <pre>
 * BasicConstraints := SEQUENCE {
 *    cA                  BOOLEAN DEFAULT FALSE,
 *    pathLenConstraint   INTEGER (0..MAX) OPTIONAL
 * }
 * </pre>
 */
public class BasicConstraints extends Asn1SequenceType {
    protected enum BasicConstraintsField implements EnumType {
        CA,
        PATH_LEN_CONSTRAINT;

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
        new Asn1FieldInfo(BasicConstraintsField.CA, Asn1Boolean.class),
        new Asn1FieldInfo(BasicConstraintsField.PATH_LEN_CONSTRAINT, Asn1Integer.class)
    };

    public BasicConstraints() {
        super(fieldInfos);
    }

    /**
     * Whether the certificate subject is a CA. The cA field is BOOLEAN
     * DEFAULT FALSE, so an absent field (the normal DER encoding for
     * end-entity certificates) means false.
     *
     * @return true if the cA field is present and true
     */
    public boolean isCA() {
        Asn1Boolean ca = getFieldAs(BasicConstraintsField.CA, Asn1Boolean.class);
        return ca != null && Boolean.TRUE.equals(ca.getValue());
    }

    /**
     * Same as {@link #isCA()}.
     *
     * @return true if the cA field is present and true
     */
    public boolean getCA() {
        return isCA();
    }

    public void setCA(boolean isCA) {
        // DER forbids encoding the DEFAULT value, so false is omitted.
        setFieldAs(BasicConstraintsField.CA, isCA ? new Asn1Boolean(true) : null);
    }

    public void setCA(Asn1Boolean isCA) {
        setCA(isCA != null && Boolean.TRUE.equals(isCA.getValue()));
    }

    /**
     * Get the pathLenConstraint, an OPTIONAL field.
     *
     * @return the constraint, or null if absent (no limit)
     */
    public BigInteger getPathLenConstraint() {
        Asn1Integer pathLen = getFieldAs(BasicConstraintsField.PATH_LEN_CONSTRAINT, Asn1Integer.class);
        return pathLen != null ? pathLen.getValue() : null;
    }

    public void setPathLenConstraint(Asn1Integer pathLenConstraint) {
        setFieldAs(BasicConstraintsField.PATH_LEN_CONSTRAINT, pathLenConstraint);
    }
}
