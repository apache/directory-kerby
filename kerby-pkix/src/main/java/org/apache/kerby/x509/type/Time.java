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
import org.apache.kerby.asn1.type.Asn1Choice;
import org.apache.kerby.asn1.type.Asn1GeneralizedTime;
import org.apache.kerby.asn1.type.Asn1UtcTime;

import java.util.Date;

/**
 *
 * <pre>
 * Time ::= CHOICE {
 *             utcTime        UTCTime,
 *             generalTime    GeneralizedTime
 *          }
 * </pre>
 */
public class Time extends Asn1Choice {
    protected enum TimeField implements EnumType {
        UTC_TIME,
        GENERAL_TIME;

        @Override
        public int getValue() {
            return ordinal();
        }

        @Override
        public String getName() {
            return name();
        }
    }

    // RFC 5280: dates from 2050-01-01T00:00:00Z on must use GeneralizedTime.
    private static final long UTC_TIME_LIMIT = 2524608000000L;

    static Asn1FieldInfo[] fieldInfos = new Asn1FieldInfo[] {
        new Asn1FieldInfo(TimeField.UTC_TIME, Asn1UtcTime.class),
        new Asn1FieldInfo(TimeField.GENERAL_TIME, Asn1GeneralizedTime.class)
    };

    public Time() {
        super(fieldInfos);
    }

    public Date getUtcTime() {
        return getChoiceValueAs(TimeField.UTC_TIME, Asn1UtcTime.class).getValue();
    }

    public void setUtcTime(Asn1UtcTime utcTime) {
        setChoiceValue(TimeField.UTC_TIME, utcTime);
    }

    public Date generalizedTime() {
        return getChoiceValueAs(TimeField.GENERAL_TIME, Asn1GeneralizedTime.class).getValue();
    }

    public void setGeneralTime(Asn1GeneralizedTime generalTime) {
        setChoiceValue(TimeField.GENERAL_TIME, generalTime);
    }

    /**
     * Get the time value, whichever of the two forms it is encoded in.
     *
     * @return the time, or null if no value is set
     */
    public Date getTime() {
        Object value = getValue();
        if (value instanceof Asn1UtcTime) {
            return ((Asn1UtcTime) value).getValue();
        }
        if (value instanceof Asn1GeneralizedTime) {
            return ((Asn1GeneralizedTime) value).getValue();
        }
        return null;
    }

    /**
     * Set the time value, using the encoding RFC 5280 requires:
     * UTCTime for dates through the year 2049, GeneralizedTime from 2050.
     *
     * @param time the time to set
     */
    public void setTime(Date time) {
        if (time.getTime() < UTC_TIME_LIMIT) {
            setUtcTime(new Asn1UtcTime(time));
        } else {
            setGeneralTime(new Asn1GeneralizedTime(time));
        }
    }
}
