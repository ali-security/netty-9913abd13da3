/*
 * Copyright 2016 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.ssl;

import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.internal.EmptyArrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.TrustManagerFactorySpi;
import javax.net.ssl.X509TrustManager;
import java.io.File;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class OpenSslClientContextTest extends SslContextTest  {

    @BeforeAll
    public static void checkOpenSsl() {
        OpenSsl.ensureAvailability();
    }

    @Override
    protected SslContext newSslContext(File crtFile, File keyFile, String pass) throws SSLException {
        return new OpenSslClientContext(crtFile, InsecureTrustManagerFactory.INSTANCE, crtFile, keyFile, pass,
                null, null, IdentityCipherSuiteFilter.INSTANCE, ApplicationProtocolConfig.DISABLED, 0, 0);
    }

    @Test
    public void testEndpointIdentificationIsNotSilentlyIgnoredForX509TrustManager() throws Exception {
        testEndpointIdentificationIsNotSilentlyIgnoredForX509TrustManager(SslProvider.OPENSSL);
        testEndpointIdentificationIsNotSilentlyIgnoredForX509TrustManager(SslProvider.OPENSSL_REFCNT);
    }

    private static void testEndpointIdentificationIsNotSilentlyIgnoredForX509TrustManager(SslProvider provider)
            throws Exception {
        final SslContextBuilder builder = SslContextBuilder.forClient()
                .sslProvider(provider)
                .trustManager(newX509TrustManagerFactory())
                .endpointIdentificationAlgorithm("HTTPS");
        if (OpenSslX509TrustManagerWrapper.isWrappingSupported()) {
            // The plain X509TrustManager is wrapped into an X509ExtendedTrustManager, which enforces the
            // configured endpoint identification algorithm.
            ReferenceCountUtil.release(builder.build());
        } else {
            // The endpoint identification algorithm can not be enforced by a plain X509TrustManager, so building
            // the context must fail instead of silently skipping the hostname verification.
            SSLException e = assertThrows(SSLException.class, builder::build);
            assertInstanceOf(UnsupportedOperationException.class, e.getCause());
        }

        // Explicitly disabling the endpoint identification must still work.
        ReferenceCountUtil.release(builder.endpointIdentificationAlgorithm(null).build());
    }

    private static TrustManagerFactory newX509TrustManagerFactory() {
        return new TrustManagerFactory(new TrustManagerFactorySpi() {
            @Override
            protected void engineInit(KeyStore keyStore) {
                // NOOP
            }

            @Override
            protected void engineInit(ManagerFactoryParameters managerFactoryParameters) {
                // NOOP
            }

            @Override
            protected TrustManager[] engineGetTrustManagers() {
                // A plain X509TrustManager (not an X509ExtendedTrustManager) which trusts all certificates.
                return new TrustManager[] {
                        new X509TrustManager() {
                            @Override
                            public void checkClientTrusted(X509Certificate[] chain, String authType) {
                                // NOOP
                            }

                            @Override
                            public void checkServerTrusted(X509Certificate[] chain, String authType) {
                                // NOOP
                            }

                            @Override
                            public X509Certificate[] getAcceptedIssuers() {
                                return EmptyArrays.EMPTY_X509_CERTIFICATES;
                            }
                        }
                };
            }
        }, null, TrustManagerFactory.getDefaultAlgorithm()) {
        };
    }
}
