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

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;

/**
 * A combined and mixed network server handling UDP and TCP.
 */
@SuppressWarnings("PMD")
public abstract class KdcNetwork {
    private static final Logger LOG = LoggerFactory.getLogger(KdcNetwork.class);
    protected static final int MAX_MESSAGE_SIZE = 65507;
    private static final int KDC_TCP_TRANSPORT_TIMEOUT = 3 * 1000;
    private static final int KDC_TCP_SERVER_TIMEOUT = 100;
    // Upper bound on datagrams handled per loop pass, so UDP is not limited
    // to one datagram per TCP accept timeout and TCP is not starved by UDP.
    private static final int MAX_UDP_MESSAGES_PER_PASS = 256;
    private static final long IO_ERROR_BACKOFF_MS = 50L;
    private TransportPair tpair;
    private boolean isStopped;
    private ServerSocket tcpServer;
    private DatagramChannel udpServer;
    private ByteBuffer recvBuffer;

    public synchronized void init() {
        isStopped = false;
    }

    public synchronized void listen(TransportPair tpair) throws IOException {
        this.tpair = tpair;

        if (tpair.tcpAddress != null) {
            tcpServer = new ServerSocket();
            tcpServer.setSoTimeout(KDC_TCP_SERVER_TIMEOUT);
            tcpServer.bind(tpair.tcpAddress);
        }

        if (tpair.udpAddress != null) {
            udpServer = DatagramChannel.open();
            udpServer.configureBlocking(false);
            udpServer.bind(tpair.udpAddress);
            recvBuffer = ByteBuffer.allocate(MAX_MESSAGE_SIZE);
        }
    }

    public synchronized void start() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                KdcNetwork.this.run();
            }
        }).start();
    }

    //CHECKSTYLE:OFF
    private void run() {
        while (!isStopped()) {
            if (tpair.tcpAddress != null) {
                try {
                    checkAndAccept();
                } catch (SocketTimeoutException e) { //NOPMD
                    //NOOP as normal
                } catch (IOException | RuntimeException e) {
                    if (isStopped()) {
                        break;
                    }
                    LOG.warn("Error occurred while checking tcp connections", e);
                    backoffAfterError();
                }
            }

            if (tpair.udpAddress != null) {
                try {
                    int count = 0;
                    while (count < MAX_UDP_MESSAGES_PER_PASS && checkUdpMessage()) {
                        count++;
                    }
                } catch (IOException | RuntimeException e) {
                    if (isStopped()) {
                        break;
                    }
                    LOG.warn("Error occurred while checking udp messages", e);
                    backoffAfterError();
                }
            }
        }
    }
    //CHECKSTYLE:ON

    private void backoffAfterError() {
        try {
            Thread.sleep(IO_ERROR_BACKOFF_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public synchronized void stop() {
        // Mark as stopped first so errors caused by closing the listeners
        // are not reported as failures by the network thread.
        isStopped = true;
        try {
            if (tcpServer != null) {
                tcpServer.close();
            }

            if (udpServer != null) {
                udpServer.close();
            }
        } catch (IOException e) {
            LOG.warn("KDC network stopping error " + e);
        }
    }

    private void checkAndAccept() throws IOException {
        if (tcpServer.isClosed()) {
            return;
        }

        Socket socket;
        if ((socket = tcpServer.accept()) != null) {
            socket.setSoTimeout(KDC_TCP_TRANSPORT_TIMEOUT);
            KrbTransport transport = new KrbTcpTransport(socket);
            onNewTransport(transport);
        }
    }

    /**
     * Receive at most one UDP datagram and dispatch it.
     *
     * @return true if a datagram was received, false if none was pending
     */
    private boolean checkUdpMessage() throws IOException {
        if (!udpServer.isOpen()) {
            return false;
        }

        InetSocketAddress fromAddress = (InetSocketAddress) udpServer.receive(recvBuffer);
        if (fromAddress == null) {
            return false;
        }

        recvBuffer.flip();
        ByteBuffer message = recvBuffer;
        recvBuffer = ByteBuffer.allocate(MAX_MESSAGE_SIZE);

        // Each datagram is a self-contained request, so it gets its own
        // transport. The transport borrows the shared server channel and
        // does not open a socket of its own.
        KdcUdpTransport transport = new KdcUdpTransport(udpServer, fromAddress);
        transport.onRecvMessage(message);
        onNewTransport(transport);
        return true;
    }

    public boolean isStopped() {
        synchronized (this) {
            return isStopped;
        }
    }

    protected abstract void onNewTransport(KrbTransport transport);
}
