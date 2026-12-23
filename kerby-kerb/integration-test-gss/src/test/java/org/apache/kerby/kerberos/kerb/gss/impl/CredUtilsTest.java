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
package org.apache.kerby.kerberos.kerb.gss.impl;

import org.ietf.jgss.GSSException;
import org.junit.jupiter.api.Test;

import javax.security.auth.Subject;
import java.security.PrivilegedExceptionAction;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class CredUtilsTest {

    @Test
    public void testCredentialsOfCurrentSubject() throws Exception {
        Subject subject = new Subject();
        subject.getPrivateCredentials().add("credential");

        assertThat(Subject.doAs(subject, (PrivilegedExceptionAction<Iterable<String>>) () ->
            CredUtils.getContextCredentials(String.class))).containsExactly("credential");
    }

    @Test
    public void testNoCurrentSubject() {
        GSSException e = assertThrows(GSSException.class,
            () -> CredUtils.getContextCredentials(String.class));
        assertThat(e.getMajor()).isEqualTo(GSSException.NO_CRED);
    }
}
