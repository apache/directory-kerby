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

import org.apache.kerby.asn1.type.Asn1Encodeable;
import org.apache.kerby.asn1.type.Asn1Integer;
import org.apache.kerby.asn1.util.HexUtil;
import org.apache.kerby.cms.type.PasswordRecipientInfo;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The modules in RFC 5280, RFC 5755 and RFC 5652 that define these types use IMPLICIT tags, except around a CHOICE.
 * The encodings here were made with BouncyCastle, except the one of IetfAttrSyntax: it reads that with an IMPLICIT tag,
 * but writes it with an EXPLICIT one.
 */
public class ExtensionTagsTest {

    static <T extends Asn1Encodeable> T decode(T value, String hex) throws IOException {
        value.decode(HexUtil.hex2bytes(hex));
        assertEncoding(value, hex);
        return value;
    }

    private static void assertEncoding(Asn1Encodeable value, String hex) throws IOException {
        assertThat(HexUtil.bytesToHex(value.encode())).isEqualToIgnoringCase(hex);
    }

    private static String dnsName(GeneralNames names) {
        assertThat(names.getElements()).hasSize(1);
        return names.getElements().get(0).getDNSName().getValue();
    }

    private static String uri(DistributionPointName name) {
        return name.getFullName().getElements().get(0).getUniformResourceIdentifier().getValue();
    }

    private static int bit(int number) {
        return 1 << (31 - number);
    }

    @Test
    public void testNameConstraints() throws IOException {
        NameConstraints constraints = decode(new NameConstraints(),
            "301ca00930078205612e6f7267a10f300d8205622e6f7267800101810105");
        GeneralSubtree permitted = constraints.getPermittedSubtrees().getElements().get(0);
        assertThat(permitted.getBase().getDNSName().getValue()).isEqualTo("a.org");
        assertThat(permitted.getMinimum()).isEqualTo(0);
        assertThat(permitted.getMaximum()).isEqualTo(-1);
        GeneralSubtree excluded = constraints.getExcludedSubtrees().getElements().get(0);
        assertThat(excluded.getBase().getDNSName().getValue()).isEqualTo("b.org");
        assertThat(excluded.getMinimum()).isEqualTo(1);
        assertThat(excluded.getMaximum()).isEqualTo(5);
    }

    @Test
    public void testPolicyConstraints() throws IOException {
        PolicyConstraints constraints = decode(new PolicyConstraints(), "3006800100810102");
        assertThat(constraints.getRequireExplicitPolicy().getValue().intValue()).isEqualTo(0);
        assertThat(constraints.getInhibitPolicyMapping().getValue().intValue()).isEqualTo(2);

        constraints = new PolicyConstraints();
        constraints.setRequireExplicitPolicy(new Asn1Integer(0));
        constraints.setInhibitPolicyMapping(new Asn1Integer(2));
        assertEncoding(constraints, "3006800100810102");
    }

    @Test
    public void testCrlDistributionPoints() throws IOException {
        CRLDistPoint points = decode(new CRLDistPoint(),
            "3030301ea00ea00c860a687474703a2f2f612f638103074080a2078205692e6f7267300ea00ca10a"
            + "300806035504030c0178");
        assertThat(points.getElements()).hasSize(2);
        DistributionPoint point = points.getElements().get(0);
        assertThat(uri(point.getDistributionPoint())).isEqualTo("http://a/c");
        assertThat(point.getReasons().getFlags()).isEqualTo(bit(1) | bit(8));
        assertThat(dnsName(point.getCRLIssuer())).isEqualTo("i.org");
        point = points.getElements().get(1);
        assertThat(point.getDistributionPoint().getNameRelativeToCRLIssuer().getElements().get(0)
            .getType().getValue()).isEqualTo("2.5.4.3");
    }

    @Test
    public void testIssuingDistributionPoint() throws IOException {
        IssuingDistributionPoint point = decode(new IssuingDistributionPoint(),
            "301aa00ea00c860a687474703a2f2f612f638101ff830205208401ff");
        assertThat(uri(point.getDistributionPoint())).isEqualTo("http://a/c");
        assertThat(point.getOnlyContainsUserCerts()).isTrue();
        assertThat(point.getOnlyContainsCACerts()).isFalse();
        assertThat(point.getOnlySomeReasons().getFlags()).isEqualTo(bit(2));
        assertThat(point.getIndirectCRL()).isTrue();
        assertThat(point.getOnlyContainsAttributeCerts()).isFalse();

        point = decode(new IssuingDistributionPoint(), "30038201ff");
        assertThat(point.getOnlyContainsCACerts()).isTrue();
        assertThat(point.getOnlyContainsUserCerts()).isFalse();

        point = new IssuingDistributionPoint();
        point.setOnlyContainsAttributeCerts(true);
        assertEncoding(point, "30038501ff");
    }

    @Test
    public void testReasonFlags() throws IOException {
        ReasonFlags flags = new ReasonFlags();
        assertEncoding(flags, "030100");
        flags.setFlag(bit(8));
        assertEncoding(flags, "0303070080");
        flags.setFlags(bit(1));
        assertEncoding(flags, "03020640");
        assertThat(decode(new ReasonFlags(), "030100").getFlags()).isEqualTo(0);

        for (String bad : new String[] {"03020840", "030107", "0306000000000001"}) {
            assertThrows(IOException.class, () -> new ReasonFlags().decode(HexUtil.hex2bytes(bad)), bad);
        }
    }

    @Test
    public void testPrivateKeyUsagePeriod() throws IOException {
        PrivateKeyUsagePeriod period = decode(new PrivateKeyUsagePeriod(),
            "3022800f32303236303130313030303030305a810f32303237303130313030303030305a");
        assertThat(period.getNotBeforeTime().getValue().getTime()).isEqualTo(1767225600000L);
        assertThat(period.getNotAfterTime().getValue().getTime()).isEqualTo(1798761600000L);
    }

    @Test
    public void testEdiPartyName() throws IOException {
        EDIPartyName name = decode(new GeneralName(), "a50aa0030c0161a103130170").getEdiPartyName();
        assertThat(name.getNameAssigner().getUtf8String().getValue()).isEqualTo("a");
        assertThat(name.getPartyName().getPrintableString().getValue()).isEqualTo("p");
    }

    @Test
    public void testRoleSyntax() throws IOException {
        RoleSyntax role = decode(new RoleSyntax(), "3012a0078205612e6f7267a107860575726e3a72");
        assertThat(dnsName(role.getRoleAuthority())).isEqualTo("a.org");
        assertThat(role.getRoleName().getUniformResourceIdentifier().getValue()).isEqualTo("urn:r");
    }

    @Test
    public void testHolder() throws IOException {
        Holder holder = decode(new Holder(),
            "302fa00c30078205612e6f7267020107a1078205682e6f7267a2160a0100300b0609608648016503"
            + "040201030400010203");
        assertThat(dnsName(holder.getBaseCertificateID().getIssuer())).isEqualTo("a.org");
        assertThat(dnsName(holder.getEntityName())).isEqualTo("h.org");
        assertThat(holder.getObjectDigestInfo().getObjectDigest().getValue()).containsExactly(1, 2, 3);
    }

    @Test
    public void testAttCertIssuer() throws IOException {
        V2Form form = decode(new AttCertIssuer(),
            "a02f30078205692e6f7267a00c30078205612e6f7267020107a1160a0100300b0609608648016503"
            + "040201030400010203").getV2Form();
        assertThat(dnsName(form.getIssuerName())).isEqualTo("i.org");
        assertThat(form.getBaseCertificateID().getSerial().getValue().intValue()).isEqualTo(7);
        assertThat(form.getObjectDigestInfo().getObjectDigest().getValue()).containsExactly(1, 2, 3);
    }

    @Test
    public void testIetfAttrSyntax() throws IOException {
        IetfAttrSyntax syntax = decode(new IetfAttrSyntax(), "300fa0078205612e6f7267300404020102");
        assertThat(dnsName(syntax.getPolicyAuthority())).isEqualTo("a.org");
        assertThat(syntax.getValues().getElements().get(0).getOctets().getValue()).containsExactly(1, 2);
    }

    @Test
    public void testTarget() throws IOException {
        assertThat(decode(new Target(),
            "a0078205742e6f7267").getTargetName().getDNSName().getValue()).isEqualTo("t.org");
        assertThat(decode(new Target(),
            "a1078205742e6f7267").getTargetGroup().getDNSName().getValue()).isEqualTo("t.org");
        TargetCert cert = decode(new Target(), "a20e300c30078205612e6f7267020107").targetCert();
        assertThat(dnsName(cert.getTargetCertificate().getIssuer())).isEqualTo("a.org");
    }

    @Test
    public void testPasswordRecipientInfo() throws IOException {
        PasswordRecipientInfo info = decode(new PasswordRecipientInfo(),
            "3023020100a00b06092a864886f70d01050c300d060b2a864886f70d010910030904020908");
        assertThat(info.getKeyDerivationAlgorithmIdentifier().getAlgorithm()).isEqualTo("1.2.840.113549.1.5.12");
        assertThat(info.getEncryptedKey().getValue()).containsExactly(9, 8);
    }
}
