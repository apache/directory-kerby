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
package org.apache.kerby.kerberos.kerb.common;

import org.apache.kerby.kerberos.kerb.KrbConstant;
import org.apache.kerby.kerberos.kerb.KrbException;
import org.apache.kerby.kerberos.kerb.type.base.NameType;
import org.apache.kerby.kerberos.kerb.type.base.PrincipalName;

import java.util.Arrays;

public class KrbUtil {

    public static final String ANONYMOUS_PRINCIPAL = "ANONYMOUS@WELLKNOWN:ANONYMOUS";
    /** First component of NT_WELLKNOWN principals */
    public static final String KRB5_WELLKNOWN_NAMESTR = "WELLKNOWN";
    public static final String KRB5_ANONYMOUS_PRINCSTR = "ANONYMOUS";
    public static final String KRB5_ANONYMOUS_REALMSTR = "WELLKNOWN:ANONYMOUS";

    /**
     * Construct TGS principal name.
     * @param realm The realm
     * @return principal
     */
    public static PrincipalName makeTgsPrincipal(String realm) {
        String nameString = KrbConstant.TGS_PRINCIPAL + "/" + realm + "@" + realm;
        return new PrincipalName(nameString, NameType.NT_SRV_INST);
    }

    /**
     * Construct TGS principal name for cross-realm.
     * @param sourceRealm The source realm
     * @param destRealm The dest realm
     * @return principal
     */
    public static PrincipalName makeTgsPrincipal(String sourceRealm, String destRealm) {
        String nameString = KrbConstant.TGS_PRINCIPAL + "/" + destRealm + "@" + sourceRealm;
        return new PrincipalName(nameString, NameType.NT_SRV_INST);
    }

    public static PrincipalName makeCrossRealmPrincipal(String localRealm, String remoteRealm) {
        String nameString = KrbConstant.TGS_PRINCIPAL + "/" + localRealm + "@" + remoteRealm;
        return new PrincipalName(nameString, NameType.NT_SRV_INST);
    }

    /**
     * Construct kadmin principal name.
     * @param realm The realm
     * @return principal
     */
    public static PrincipalName makeKadminPrincipal(String realm) {
        String nameString = "kadmin/" + realm + "@" + realm;
        return new PrincipalName(nameString, NameType.NT_PRINCIPAL);
    }

    /**
     * Construct the kadmin principal
     * @param principal The principal name
     * @param realm The realm
     * @return principal
     */
    public static PrincipalName makeKadminPrincipal(String principal, String realm) {
        String nameString = principal + "@" + realm;
        return new PrincipalName(nameString, NameType.NT_PRINCIPAL);
    }

    public static boolean pricipalCompareIgnoreRealm(PrincipalName princ1, PrincipalName princ2)
            throws KrbException {

        if (princ1 != null && princ2 != null) {
            return princ1.getNameStrings().equals(princ2.getNameStrings());
        } else {
            throw new KrbException("principal can't be null.");
        }
    }

    /**
     * Check if a principal has the anonymous name of RFC 8062, WELLKNOWN/ANONYMOUS, in any realm.
     * @param principal The principal name
     * @return true if the name is anonymous
     */
    public static boolean isAnonymousPrincipal(PrincipalName principal) {
        return Arrays.asList(KRB5_WELLKNOWN_NAMESTR, KRB5_ANONYMOUS_PRINCSTR).equals(principal.getNameStrings());
    }

    public static PrincipalName makeAnonymousPrincipal() {
        PrincipalName principalName = new PrincipalName(KRB5_WELLKNOWN_NAMESTR + "/" + KRB5_ANONYMOUS_PRINCSTR);
        principalName.setRealm(KRB5_ANONYMOUS_REALMSTR);
        principalName.setNameType(NameType.NT_WELLKNOWN);
        return principalName;
    }
}
