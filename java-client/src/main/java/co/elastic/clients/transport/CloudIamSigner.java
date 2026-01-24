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

import javax.annotation.Nullable;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Helper to generate the X-ES-IAM-Signed header for Aliyun STS GetCallerIdentity.
 */
public final class CloudIamSigner {
    public static final String SIGNED_HEADER = "X-ES-IAM-Signed";
    public static final String ACTION_GET_CALLER_IDENTITY = "GetCallerIdentity";
    public static final String STS_VERSION = "2015-04-01";
    public static final String SIGNATURE_VERSION = "1.0";
    public static final String FORMAT_JSON = "JSON";
    public static final String SIG_HMAC_SHA1 = "HMAC-SHA1";
    public static final String SIG_HMAC_SHA256 = "HMAC-SHA256";

    private CloudIamSigner() {}

    public static Builder builder(String accessKeyId, String accessKeySecret) {
        return new Builder(accessKeyId, accessKeySecret);
    }

    public static final class Builder {
        private final String accessKeyId;
        private final String accessKeySecret;
        private String securityToken;
        private String signatureMethod = SIG_HMAC_SHA1;
        private String action = ACTION_GET_CALLER_IDENTITY;
        private String version = STS_VERSION;
        private String format = FORMAT_JSON;
        private String signatureNonce;
        private Instant timestamp;

        private Builder(String accessKeyId, String accessKeySecret) {
            this.accessKeyId = accessKeyId;
            this.accessKeySecret = accessKeySecret;
        }

        public Builder securityToken(@Nullable String securityToken) {
            this.securityToken = securityToken;
            return this;
        }

        public Builder signatureMethod(String signatureMethod) {
            this.signatureMethod = signatureMethod;
            return this;
        }

        public Builder action(String action) {
            this.action = action;
            return this;
        }

        public Builder version(String version) {
            this.version = version;
            return this;
        }

        public Builder format(String format) {
            this.format = format;
            return this;
        }

        public Builder signatureNonce(String signatureNonce) {
            this.signatureNonce = signatureNonce;
            return this;
        }

        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Builds the base64 JSON payload to be placed in the {@code X-ES-IAM-Signed} header.
         */
        public String buildHeader() {
            Map<String, String> params = buildParams();
            String json = toJson(params);
            return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
        }

        /**
         * Creates transport options with the signed header set.
         */
        public TransportOptions applyTo(@Nullable TransportOptions options) {
            TransportOptions.Builder builder = options == null
                ? new DefaultTransportOptions.Builder()
                : options.toBuilder();
            builder.setHeader(SIGNED_HEADER, buildHeader());
            return builder.build();
        }

        private Map<String, String> buildParams() {
            validateRequired(accessKeyId, "accessKeyId");
            validateRequired(accessKeySecret, "accessKeySecret");
            String nonce = signatureNonce == null ? UUID.randomUUID().toString() : signatureNonce;
            Instant ts = timestamp == null ? Instant.now().truncatedTo(ChronoUnit.SECONDS) : timestamp;

            Map<String, String> params = new TreeMap<>();
            params.put("Action", action);
            params.put("Version", version);
            params.put("Format", format);
            params.put("AccessKeyId", accessKeyId);
            params.put("SignatureMethod", signatureMethod);
            params.put("SignatureVersion", SIGNATURE_VERSION);
            params.put("SignatureNonce", nonce);
            params.put("Timestamp", ts.toString());
            if (securityToken != null && securityToken.isEmpty() == false) {
                params.put("SecurityToken", securityToken);
            }
            String canonical = canonicalize(params);
            String stringToSign = "GET&%2F&" + percentEncode(canonical);
            String signature = sign(accessKeySecret, stringToSign, signatureMethod);
            params.put("Signature", signature);
            return params;
        }
    }

    private static void validateRequired(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
    }

    private static String canonicalize(Map<String, String> params) {
        StringBuilder builder = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (first == false) {
                builder.append('&');
            }
            first = false;
            builder.append(percentEncode(entry.getKey())).append('=').append(percentEncode(entry.getValue()));
        }
        return builder.toString();
    }

    private static String sign(String secret, String stringToSign, String signatureMethod) {
        String algo;
        if (SIG_HMAC_SHA1.equals(signatureMethod)) {
            algo = "HmacSHA1";
        } else if (SIG_HMAC_SHA256.equals(signatureMethod)) {
            algo = "HmacSHA256";
        } else {
            throw new IllegalArgumentException("unsupported signature method: " + signatureMethod);
        }
        try {
            Mac mac = Mac.getInstance(algo);
            mac.init(new SecretKeySpec((secret + "&").getBytes(StandardCharsets.UTF_8), algo));
            byte[] digest = mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("failed to sign request", e);
        }
    }

    private static String toJson(Map<String, String> params) {
        StringBuilder builder = new StringBuilder();
        builder.append('{');
        boolean first = true;
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (first == false) {
                builder.append(',');
            }
            first = false;
            builder.append('"').append(escapeJson(entry.getKey())).append('"').append(':');
            builder.append('"').append(escapeJson(entry.getValue())).append('"');
        }
        builder.append('}');
        return builder.toString();
    }

    private static String escapeJson(String value) {
        StringBuilder builder = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\':
                case '"':
                    builder.append('\\').append(c);
                    break;
                case '\b':
                    builder.append("\\b");
                    break;
                case '\f':
                    builder.append("\\f");
                    break;
                case '\n':
                    builder.append("\\n");
                    break;
                case '\r':
                    builder.append("\\r");
                    break;
                case '\t':
                    builder.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        builder.append(String.format("\\u%04x", (int) c));
                    } else {
                        builder.append(c);
                    }
            }
        }
        return builder.toString();
    }

    private static String percentEncode(String value) {
        StringBuilder builder = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xff);
            if ((c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-' || c == '_' || c == '.' || c == '~') {
                builder.append(c);
            } else {
                builder.append('%');
                builder.append(String.format("%02X", b & 0xff));
            }
        }
        return builder.toString();
    }
}
