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

import org.apache.kerby.asn1.type.Asn1GeneralizedTime;
import org.apache.kerby.x509.type.AttCertValidityPeriod;
import org.apache.kerby.x509.type.Certificate;
import org.apache.kerby.x509.type.Time;
import org.apache.kerby.x509.type.Validity;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;

public class CertificateValidityTest extends CmsTestBase {
    private static final byte UTC_TIME_TAG = 0x17;
    private static final byte GENERALIZED_TIME_TAG = 0x18;

    @Test
    public void testUtcTimeValidity() throws IOException {
        Validity validity = decodeValidity("/certificate1.txt");

        assertThat(validity.getNotBefore().getTime())
                .isEqualTo(date("2000-06-02T07:56:21Z"));
        assertThat(validity.getNotAfter().getTime())
                .isEqualTo(date("2001-06-02T07:56:21Z"));
    }

    @Test
    public void testGeneralizedTimeValidity() throws IOException {
        // notBefore is UTCTime, notAfter (2067) must be GeneralizedTime per RFC 5280.
        Validity validity = decodeValidity("/certificate-generalized-time.txt");

        assertThat(validity.getNotBefore().getTime())
                .isEqualTo(date("2026-01-01T00:00:00Z"));
        assertThat(validity.getNotAfter().getTime())
                .isEqualTo(date("2067-01-26T00:00:00Z"));
    }

    @Test
    public void testCertificateWithGeneralizedTimeRoundTrips() throws IOException {
        byte[] data = readDataFile("/certificate-generalized-time.txt");
        Certificate certificate = new Certificate();
        certificate.decode(data);

        assertThat(certificate.encode()).isEqualTo(data);
    }

    @Test
    public void testTimeChoosesEncodingByYear() throws IOException {
        assertEncodedAs(date("2049-12-31T23:59:59Z"), UTC_TIME_TAG);
        assertEncodedAs(date("2050-01-01T00:00:00Z"), GENERALIZED_TIME_TAG);
    }

    @Test
    public void testValidityRoundTrip() throws IOException {
        Validity validity = new Validity();
        validity.setNotBefore(time(date("2020-01-01T00:00:00Z")));
        validity.setNotAfter(time(date("2060-01-01T00:00:00Z")));

        Validity decoded = new Validity();
        decoded.decode(validity.encode());

        assertThat(decoded.getNotBefore().getTime()).isEqualTo(date("2020-01-01T00:00:00Z"));
        assertThat(decoded.getNotAfter().getTime()).isEqualTo(date("2060-01-01T00:00:00Z"));
    }

    @Test
    public void testAttCertValidityPeriodRoundTrip() throws IOException {
        AttCertValidityPeriod period = new AttCertValidityPeriod();
        period.setNotBeforeTime(new Asn1GeneralizedTime(date("2020-01-01T00:00:00Z")));
        period.setNotAfterTime(new Asn1GeneralizedTime(date("2030-01-01T00:00:00Z")));

        byte[] encoded = period.encode();
        // RFC 5755: both fields are GeneralizedTime, even before 2050.
        assertThat(encoded[2]).isEqualTo(GENERALIZED_TIME_TAG);

        AttCertValidityPeriod decoded = new AttCertValidityPeriod();
        decoded.decode(encoded);

        assertThat(decoded.getNotBeforeTime().getValue()).isEqualTo(date("2020-01-01T00:00:00Z"));
        assertThat(decoded.getNotAfterTime().getValue()).isEqualTo(date("2030-01-01T00:00:00Z"));
    }

    private static Validity decodeValidity(String resource) throws IOException {
        Certificate certificate = new Certificate();
        certificate.decode(readDataFile(resource));
        return certificate.getTBSCertificate().getValidity();
    }

    private static void assertEncodedAs(Date date, byte expectedTag) throws IOException {
        Time time = time(date);
        byte[] encoded = time.encode();
        assertThat(encoded[0]).as("tag of %s in %s", date, Arrays.toString(encoded))
                .isEqualTo(expectedTag);

        Time decoded = new Time();
        decoded.decode(encoded);
        assertThat(decoded.getTime()).isEqualTo(date);
    }

    private static Time time(Date date) {
        Time time = new Time();
        time.setTime(date);
        return time;
    }

    private static Date date(String iso) {
        return Date.from(Instant.parse(iso));
    }
}
