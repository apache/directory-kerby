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
package org.apache.kerby.kerberos.kerb.transport;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;

/**
 * Default implementation of {@link KrbTransport} using UDP.
 */
public class KrbUdpTransport
        extends AbstractKrbTransport implements KrbTransport {
    private DatagramChannel channel;
    private InetSocketAddress remoteAddress;
    private ByteBuffer recvBuffer;
    // Whether this transport opened the channel and so must close it.
    private final boolean ownChannel;

    public KrbUdpTransport(InetSocketAddress remoteAddress) throws IOException {
        this.remoteAddress = remoteAddress;
        this.ownChannel = true;

        DatagramChannel tmpChannel = DatagramChannel.open();
        try {
            tmpChannel.configureBlocking(true);
            tmpChannel.connect(remoteAddress);
        } catch (IOException | RuntimeException e) {
            closeQuietly(tmpChannel);
            throw e;
        }
        setChannel(tmpChannel);

        recvBuffer = ByteBuffer.allocate(65507);
    }

    /**
     * Create a transport that uses an existing channel owned by someone
     * else, such as a server's shared listening channel. The channel is not
     * closed by {@link #release()}. Subclasses using this constructor must
     * override {@link #receiveMessage()}.
     *
     * @param channel the shared channel
     * @param remoteAddress the remote peer
     */
    protected KrbUdpTransport(DatagramChannel channel, InetSocketAddress remoteAddress) {
        this.remoteAddress = remoteAddress;
        this.ownChannel = false;
        setChannel(channel);
    }

    protected void setChannel(DatagramChannel channel) {
        this.channel = channel;
    }

    @Override
    public void sendMessage(ByteBuffer message) throws IOException {
        channel.send(message, remoteAddress);
    }

    @Override
    public ByteBuffer receiveMessage() throws IOException {
        recvBuffer.clear();
        channel.receive(recvBuffer);
        recvBuffer.flip();
        return recvBuffer;
    }

    @Override
    public boolean isTcp() {
        return false;
    }

    @Override
    public InetAddress getRemoteAddress() {
        return remoteAddress.getAddress();
    }

    @Override
    public void release() {
        if (ownChannel) {
            closeQuietly(channel);
        }
    }

    private static void closeQuietly(DatagramChannel ch) {
        if (ch != null) {
            try {
                ch.close();
            } catch (IOException e) { //NOPMD
                // Ignore close failure during cleanup
            }
        }
    }
}
