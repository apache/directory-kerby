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

import org.apache.kerby.kerberos.kerb.type.base.EncryptionKey;
import org.ietf.jgss.GSSException;
import sun.security.jgss.GSSCaller;

/**
 * A context with a given key, to test tokens without a KDC. Surefire loads the test classes in the JVM of
 * Maven, which can't access the JDK-internal GSS-API classes, so they must only use this through create().
 */
final class GssContextStub extends GssContext {
    private final GssEncryptor encryptor;
    private final boolean initiator;
    private final boolean confState;

    private GssContextStub(EncryptionKey key, boolean initiator, boolean confState) throws GSSException {
        super(GSSCaller.CALLER_UNKNOWN, (GssAcceptCred) null);
        this.encryptor = new GssEncryptor(key);
        this.initiator = initiator;
        this.confState = confState;
    }

    static GssContext create(EncryptionKey key, boolean initiator, boolean confState) throws GSSException {
        return new GssContextStub(key, initiator, confState);
    }

    @Override
    public GssEncryptor getGssEncryptor() {
        return encryptor;
    }

    @Override
    public boolean isInitiator() {
        return initiator;
    }

    @Override
    public boolean getConfState() {
        return confState;
    }
}
