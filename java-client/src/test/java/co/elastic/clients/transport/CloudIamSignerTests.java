/*
 * Licensed to Elasticsearch B.V. under one or more contributor
 * license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright
 * ownership. Elasticsearch B.V. licenses this file to you under
 * the Apache License, Version 2.0 (the "License"); you may
 * not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package co.elastic.clients.transport;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class CloudIamSignerTests {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    public void testBuildHeaderHmacSha1() throws Exception {
        CloudIamSigner.Builder builder = CloudIamSigner.builder("AKIDEXAMPLE", "secret123")
            .signatureNonce("nonce-123")
            .timestamp(Instant.parse("2025-01-01T00:00:00Z"))
            .securityToken("token+/=");

        String header = builder.buildHeader();
        Map<String, String> payload = decodePayload(header);
        assertEquals("AKIDEXAMPLE", payload.get("AccessKeyId"));
        assertEquals("token+/=", payload.get("SecurityToken"));
        assertEquals("DlsWDkoPPve3Sb9Y/z5yPPGMe+A=", payload.get("Signature"));
    }

    @Test
    public void testBuildHeaderHmacSha256() throws Exception {
        CloudIamSigner.Builder builder = CloudIamSigner.builder("AKIDEXAMPLE", "secret123")
            .signatureMethod(CloudIamSigner.SIG_HMAC_SHA256)
            .signatureNonce("nonce-456")
            .timestamp(Instant.parse("2025-01-01T00:00:00Z"));

        String header = builder.buildHeader();
        Map<String, String> payload = decodePayload(header);
        assertEquals("5ISYy6nugsdIyAHF05ORcXM6knvlQoEsvk8tBwnhAGI=", payload.get("Signature"));
    }

    @Test
    public void testApplyToTransportOptionsAddsHeader() {
        CloudIamSigner.Builder builder = CloudIamSigner.builder("AKIDEXAMPLE", "secret123")
            .signatureNonce("nonce-789")
            .timestamp(Instant.parse("2025-01-01T00:00:00Z"));
        TransportOptions options = builder.applyTo(new DefaultTransportOptions.Builder().build());

        boolean found = options.headers().stream()
            .anyMatch(entry -> CloudIamSigner.SIGNED_HEADER.equals(entry.getKey()));
        assertTrue(found);
    }

    @Test
    public void testUnsupportedSignatureMethodThrows() {
        CloudIamSigner.Builder builder = CloudIamSigner.builder("AKIDEXAMPLE", "secret123")
            .signatureMethod("HMAC-SHA512")
            .signatureNonce("nonce-123")
            .timestamp(Instant.parse("2025-01-01T00:00:00Z"));

        assertThrows(IllegalArgumentException.class, builder::buildHeader);
    }

    private Map<String, String> decodePayload(String header) throws Exception {
        byte[] raw = Base64.getDecoder().decode(header);
        String json = new String(raw, StandardCharsets.UTF_8);
        return MAPPER.readValue(json, new TypeReference<Map<String, String>>() {});
    }
}
