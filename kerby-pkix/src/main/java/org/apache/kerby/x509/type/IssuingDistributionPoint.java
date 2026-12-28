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
import org.apache.kerby.asn1.ExplicitField;
import org.apache.kerby.asn1.ImplicitField;
import org.apache.kerby.asn1.type.Asn1Boolean;
import org.apache.kerby.asn1.type.Asn1SequenceType;

/**
 * <pre>
 * IssuingDistributionPoint ::= SEQUENCE { 
 *   distributionPoint          [0] DistributionPointName OPTIONAL, 
 *   onlyContainsUserCerts      [1] BOOLEAN DEFAULT FALSE, 
 *   onlyContainsCACerts        [2] BOOLEAN DEFAULT FALSE, 
 *   onlySomeReasons            [3] ReasonFlags OPTIONAL, 
 *   indirectCRL                [4] BOOLEAN DEFAULT FALSE,
 *   onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE
 * }
 * </pre>
 */
public class IssuingDistributionPoint extends Asn1SequenceType {
    protected enum IDPointField implements EnumType {
        DISTRIBUTION_POINT,
        ONLY_CONTAINS_USER_CERTS,
        ONLY_CONTAINS_CA_CERTS,
        ONLY_SOME_REASONS,
        INDIRECT_CRL,
        ONLY_CONTAINS_ATTRIBUTE_CERTS;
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
        new ExplicitField(IDPointField.DISTRIBUTION_POINT, DistributionPointName.class),
        new ImplicitField(IDPointField.ONLY_CONTAINS_USER_CERTS, Asn1Boolean.class),
        new ImplicitField(IDPointField.ONLY_CONTAINS_CA_CERTS, Asn1Boolean.class),
        new ImplicitField(IDPointField.ONLY_SOME_REASONS, ReasonFlags.class),
        new ImplicitField(IDPointField.INDIRECT_CRL, Asn1Boolean.class),
        new ImplicitField(IDPointField.ONLY_CONTAINS_ATTRIBUTE_CERTS, Asn1Boolean.class)
    };

    public IssuingDistributionPoint() {
        super(fieldInfos);
    }

    public DistributionPointName getDistributionPoint() {
        return getFieldAs(IDPointField.DISTRIBUTION_POINT, DistributionPointName.class);
    }

    public void setDistributionPoint(DistributionPointName distributionPoint) {
        setFieldAs(IDPointField.DISTRIBUTION_POINT, distributionPoint);
    }

    public boolean getOnlyContainsUserCerts() {
        return getDefaultFalse(IDPointField.ONLY_CONTAINS_USER_CERTS);
    }

    public void setOnlyContainsUserCerts(boolean onlyContainsUserCerts) {
        setDefaultFalse(IDPointField.ONLY_CONTAINS_USER_CERTS, onlyContainsUserCerts);
    }

    public boolean getOnlyContainsCACerts() {
        return getDefaultFalse(IDPointField.ONLY_CONTAINS_CA_CERTS);
    }

    public void setOnlyContainsCaCerts(boolean onlyContainsCaCerts) {
        setDefaultFalse(IDPointField.ONLY_CONTAINS_CA_CERTS, onlyContainsCaCerts);
    }

    public ReasonFlags getOnlySomeReasons() {
        return getFieldAs(IDPointField.ONLY_SOME_REASONS, ReasonFlags.class);
    }

    public void setOnlySomeReasons(ReasonFlags onlySomeReasons) {
        setFieldAs(IDPointField.ONLY_SOME_REASONS, onlySomeReasons);
    }

    public boolean getIndirectCRL() {
        return getDefaultFalse(IDPointField.INDIRECT_CRL);
    }

    public void setIndirectCrl(boolean indirectCrl) {
        setDefaultFalse(IDPointField.INDIRECT_CRL, indirectCrl);
    }

    public boolean getOnlyContainsAttributeCerts() {
        return getDefaultFalse(IDPointField.ONLY_CONTAINS_ATTRIBUTE_CERTS);
    }

    public void setOnlyContainsAttributeCerts(boolean onlyContainsAttributeCerts) {
        setDefaultFalse(IDPointField.ONLY_CONTAINS_ATTRIBUTE_CERTS, onlyContainsAttributeCerts);
    }

    // BOOLEAN DEFAULT FALSE: absent means false, and DER requires false to be omitted.
    private boolean getDefaultFalse(EnumType field) {
        Asn1Boolean value = getFieldAs(field, Asn1Boolean.class);
        return value != null && Boolean.TRUE.equals(value.getValue());
    }

    private void setDefaultFalse(EnumType field, boolean value) {
        setFieldAs(field, value ? new Asn1Boolean(true) : null);
    }
}
