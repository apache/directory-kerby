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

import com.sun.management.UnixOperatingSystemMXBean;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for UDP handling in {@link KdcNetwork} and the UDP transports.
 */
public class KdcNetworkUdpTest {
    private static final int PACKET_COUNT = 50;
    private static final byte[] PAYLOAD = new byte[] {0x01};

    private static UnixOperatingSystemMXBean unixBean() {
        OperatingSystemMXBean osBean = ManagementFactory.getOperatingSystemMXBean();
        Assumptions.assumeTrue(osBean instanceof UnixOperatingSystemMXBean,
            "Requires UnixOperatingSystemMXBean to count open file descriptors");
        return (UnixOperatingSystemMXBean) osBean;
    }

    /**
     * Find a port that is free for both TCP and UDP.
     */
    private static int freePort() throws IOException {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        for (int i = 0; i < 20; i++) {
            int port;
            try (ServerSocket tcp = new ServerSocket(0, 1, loopback)) {
                port = tcp.getLocalPort();
            }
            try (DatagramSocket udp = new DatagramSocket(port, loopback)) {
                return port;
            } catch (IOException e) { //NOPMD
                // Try another port
            }
        }
        throw new IOException("No free port found");
    }

    /**
     * Start a network whose handler reads the one message of each transport,
     * counts it, and releases the transport. The first {@code failFirst}
     * messages make the handler throw.
     */
    private static KdcNetwork startNetwork(boolean withTcp, int port, final AtomicInteger received,
                                           final CountDownLatch latch, final int failFirst) throws IOException {
        KdcNetwork network = new KdcNetwork() {
            @Override
            protected void onNewTransport(KrbTransport transport) {
                try {
                    ByteBuffer msg = transport.receiveMessage();
                    if (msg != null && msg.remaining() > 0) {
                        int count = received.incrementAndGet();
                        latch.countDown();
                        if (count <= failFirst) {
                            throw new IllegalStateException("Handler failure " + count);
                        }
                    }
                } catch (IOException e) { //NOPMD
                    // Checked through the latch
                } finally {
                    transport.release();
                }
            }
        };

        InetAddress loopback = InetAddress.getLoopbackAddress();
        TransportPair tpair = new TransportPair();
        if (withTcp) {
            tpair.tcpAddress = new InetSocketAddress(loopback, port);
        }
        tpair.udpAddress = new InetSocketAddress(loopback, port);
        network.init();
        network.listen(tpair);
        network.start();
        return network;
    }

    private static void send(DatagramSocket sender, int port, int count) throws Exception {
        InetSocketAddress target = new InetSocketAddress(InetAddress.getLoopbackAddress(), port);
        for (int i = 0; i < count; i++) {
            sender.send(new DatagramPacket(PAYLOAD, PAYLOAD.length, target));
            Thread.sleep(1);
        }
    }

    private static void waitFor(AtomicInteger counter, int expected, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (counter.get() < expected && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
    }

    @Test
    public void testIncomingUdpDoesNotLeakFileDescriptors() throws Exception {
        UnixOperatingSystemMXBean bean = unixBean();
        int port = freePort();
        AtomicInteger received = new AtomicInteger();
        CountDownLatch latch = new CountDownLatch(PACKET_COUNT);
        KdcNetwork network = startNetwork(false, port, received, latch, 0);

        try (DatagramSocket sender = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            Thread.sleep(50);
            long fdBefore = bean.getOpenFileDescriptorCount();
            send(sender, port, PACKET_COUNT);
            assertThat(latch.await(10, TimeUnit.SECONDS)).isTrue();
            long fdDelta = bean.getOpenFileDescriptorCount() - fdBefore;
            assertThat(fdDelta).as("Open file descriptor growth over %d datagrams", PACKET_COUNT)
                .isLessThanOrEqualTo(2L);

            // The shared listener must still work after every transport was released
            send(sender, port, 1);
            waitFor(received, PACKET_COUNT + 1, 5000);
            assertThat(received.get()).isEqualTo(PACKET_COUNT + 1);
        } finally {
            network.stop();
        }
    }

    @Test
    public void testClientReleaseClosesChannel() throws Exception {
        UnixOperatingSystemMXBean bean = unixBean();
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (DatagramSocket sink = new DatagramSocket(0, loopback)) {
            InetSocketAddress target = new InetSocketAddress(loopback, sink.getLocalPort());
            long fdBefore = bean.getOpenFileDescriptorCount();
            for (int i = 0; i < PACKET_COUNT; i++) {
                new KrbUdpTransport(target).release();
            }
            long fdDelta = bean.getOpenFileDescriptorCount() - fdBefore;
            assertThat(fdDelta).as("Open file descriptor growth over %d client transports", PACKET_COUNT)
                .isLessThanOrEqualTo(2L);
        }
    }

    @Test
    public void testHandlerFailureDoesNotStopNetwork() throws Exception {
        int port = freePort();
        AtomicInteger received = new AtomicInteger();
        CountDownLatch latch = new CountDownLatch(3);
        KdcNetwork network = startNetwork(true, port, received, latch, 2);
        try (DatagramSocket sender = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            Thread.sleep(50);
            for (int i = 1; i <= 3; i++) {
                send(sender, port, 1);
                waitFor(received, i, 2000);
            }
            assertThat(latch.await(5, TimeUnit.SECONDS))
                .as("Network should keep running after handler failures").isTrue();
            assertThat(network.isStopped()).isFalse();
        } finally {
            network.stop();
        }
    }

    @Test
    public void testUdpNotLimitedByTcpAcceptTimeout() throws Exception {
        int port = freePort();
        AtomicInteger received = new AtomicInteger();
        CountDownLatch latch = new CountDownLatch(PACKET_COUNT);
        KdcNetwork network = startNetwork(true, port, received, latch, 0);
        try (DatagramSocket sender = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            Thread.sleep(50);
            send(sender, port, PACKET_COUNT);
            // Previously only one datagram was handled per 100ms TCP accept timeout
            assertThat(latch.await(2, TimeUnit.SECONDS))
                .as("All datagrams should be handled quickly while TCP is also enabled").isTrue();
        } finally {
            network.stop();
        }
    }
}
