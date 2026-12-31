#include "dict_types.h"
#include "list.h"
#include <stdlib.h>
#include <string.h>

extern const void* EVP_sha256(void);
extern unsigned char* HMAC(const void* evp_md, const void* key, int key_len,
                           const unsigned char* data, unsigned long data_len,
                           unsigned char* output, unsigned int* output_len);
extern long time(long* result);

static char b64_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static String base64url_encode(const unsigned char* data, int length) {
    int capacity = ((length + 2) / 3) * 4 + 1;
    char output[capacity];
    int out = 0;
    for (int i = 0; i < length; i += 3) {
        unsigned int value = (unsigned int)data[i] << 16;
        int remaining = length - i;
        if (remaining > 1) value |= (unsigned int)data[i + 1] << 8;
        if (remaining > 2) value |= data[i + 2];
        output[out++] = b64_alphabet[(value >> 18) & 63];
        output[out++] = b64_alphabet[(value >> 12) & 63];
        if (remaining > 1) output[out++] = b64_alphabet[(value >> 6) & 63];
        if (remaining > 2) output[out++] = b64_alphabet[value & 63];
    }
    return String.Copy(output, out);
}

static String base64url_decode(String input) {
    if (input == null) return null;
    int length = (int)strlen(input);
    if (length % 4 == 1) return null;
    char* text = (char*)input;
    char output[length * 3 / 4 + 4];
    int out = 0;
    unsigned int value = 0;
    int bits = -8;
    for (int i = 0; i < length; i++) {
        int decoded = base64_value(text[i]);
        if (decoded < 0) return null;
        value = (value << 6) | (unsigned int)decoded;
        bits += 6;
        if (bits >= 0) {
            output[out++] = (char)((value >> bits) & 255);
            bits -= 8;
        }
    }
    return String.Copy(output, out);
}

int auth_constant_time_equal(String left, String right) {
    if (left == null || right == null) return 0;
    char* a = (char*)left;
    char* b = (char*)right;
    int a_length = (int)strlen(a);
    int b_length = (int)strlen(b);
    int length = a_length > b_length ? a_length : b_length;
    unsigned int difference = (unsigned int)(a_length ^ b_length);
    for (int i = 0; i < length; i++) {
        unsigned char ac = i < a_length ? (unsigned char)a[i] : 0;
        unsigned char bc = i < b_length ? (unsigned char)b[i] : 0;
        difference |= (unsigned int)(ac ^ bc);
    }
    return difference == 0;
}

static String jwt_signature(String signing_input, String secret) {
    unsigned char digest[32];
    unsigned int digest_length = 0;
    unsigned char* result = HMAC(
        EVP_sha256(), secret, (int)strlen(secret),
        (unsigned char*)(char*)signing_input, strlen(signing_input),
        digest, &digest_length);
    if (result == null || digest_length != 32) return null;
    return base64url_encode(digest, 32);
}

static String jwt_create_internal(String subject, String session_id, String secret, int lifetime_seconds, int supervisor) {
    if (subject == null || subject.Empty()
        || secret == null || strlen(secret) < 32
        || lifetime_seconds <= 0) return null;
    long now = time(null);
    long expires = now + lifetime_seconds;
    String header = base64url_encode(
        (unsigned char*)"{\"alg\":\"HS256\",\"typ\":\"JWT\"}", 27);
    String payload_json;
    if (session_id != null && supervisor >= 0) {
        String supervisor_json = supervisor != 0 ? "true" : "false";
        payload_json = f"{{\"sub\":\"{subject}\",\"sid\":\"{session_id}\",\"supervisor\":{supervisor_json},\"iss\":\"safewatch\",\"aud\":\"safewatch-api\",\"iat\":{now},\"exp\":{expires}}}";
    } else if (session_id != null) {
        payload_json = f"{{\"sub\":\"{subject}\",\"sid\":\"{session_id}\",\"iss\":\"safewatch\",\"aud\":\"safewatch-api\",\"iat\":{now},\"exp\":{expires}}}";
    } else {
        payload_json = f"{{\"sub\":\"{subject}\",\"iss\":\"safewatch\",\"aud\":\"safewatch-api\",\"iat\":{now},\"exp\":{expires}}}";
    }
    String payload = base64url_encode(
        (unsigned char*)(char*)payload_json, (int)strlen(payload_json));
    String signing_input = header + "." + payload;
    String signature = jwt_signature(signing_input, secret);
    if (signature == null) return null;
    return signing_input + "." + signature;
}

String jwt_create(String subject, String secret, int lifetime_seconds) {
    return jwt_create_internal(subject, null, secret, lifetime_seconds, -1);
}

String jwt_create_session(String subject, String session_id, String secret, int lifetime_seconds, bool supervisor) {
    if (session_id == null || session_id.Empty()) return null;
    return jwt_create_internal(subject, session_id, secret, lifetime_seconds, supervisor ? 1 : 0);
}

static bool numeric(dict value) {
    return value != 0 && (value.Type() == DICT_INT64 || value.Type() == DICT_NUMBER);
}

static dict jwt_verified_claims(String token, String secret) {
    if (token == null || secret == null || strlen(secret) < 32)
        return 0;
    int length = (int)strlen(token);
    if (length < 20 || length > 8192) return 0;

    owned auto parts = token.Split(".");
    if (parts.Count() != 3) return 0;
    String header_part = parts.Get(0);
    String payload_part = parts.Get(1);
    String supplied_signature = parts.Get(2);
    if (header_part.Empty() || payload_part.Empty() || supplied_signature.Empty()) return 0;

    String signing_input = header_part + "." + payload_part;
    String expected_signature = jwt_signature(signing_input, secret);
    if (!auth_constant_time_equal(supplied_signature, expected_signature)) return 0;

    String header_json = base64url_decode(header_part);
    String payload_json = base64url_decode(payload_part);
    if (header_json == null || payload_json == null) return 0;

    dict header = json(header_json);
    dict claims = json(payload_json);
    if (header == 0 || header.Type() != DICT_OBJECT
        || claims == 0 || claims.Type() != DICT_OBJECT) return 0;
    if (header.alg == 0 || header.alg.Type() != DICT_STRING
        || claims.sub == 0 || claims.sub.Type() != DICT_STRING
        || claims.iss == 0 || claims.iss.Type() != DICT_STRING
        || claims.aud == 0 || claims.aud.Type() != DICT_STRING
        || !numeric(claims.exp)) return 0;

    String algorithm = (char*)header.alg;
    String issuer = (char*)claims.iss;
    String audience = (char*)claims.aud;
    String subject = (char*)claims.sub;
    if (algorithm != "HS256" || issuer != "safewatch"
        || audience != "safewatch-api" || subject.Empty()) return 0;

    long now = time(null);
    double expires = (double)claims.exp;
    if (expires <= (double)now) return 0;
    if (claims.iat != 0 && (!numeric(claims.iat) || (double)claims.iat > (double)(now + 30)))
        return 0;
    if (claims.nbf != 0 && (!numeric(claims.nbf) || (double)claims.nbf > (double)(now + 30)))
        return 0;
    return claims;
}

static String bearer_token(String authorization) {
    if (authorization == null || authorization.Length() < 8) return null;
    if (authorization.Substr(0, 7).Lower() != "bearer ") return null;
    return authorization.Substr(7, (int)authorization.Length() - 7);
}

int auth_bearer_valid(String authorization, String secret) {
    return jwt_verified_claims(bearer_token(authorization), secret) != 0;
}

static String bearer_string_claim(String authorization, String secret, bool session_claim) {
    dict claims = jwt_verified_claims(bearer_token(authorization), secret);
    if (claims == 0) return null;
    dict value;
    if (session_claim) value = claims.sid;
    else value = claims.sub;
    if (value == 0 || value.Type() != DICT_STRING) return null;
    return (char*)value;
}

String auth_bearer_subject(String authorization, String secret) {
    return bearer_string_claim(authorization, secret, false);
}

String auth_bearer_session_id(String authorization, String secret) {
    return bearer_string_claim(authorization, secret, true);
}

int auth_bearer_supervisor(String authorization, String secret) {
    dict claims = jwt_verified_claims(bearer_token(authorization), secret);
    if (claims == 0) return 0;
    return claims.supervisor != 0 && claims.supervisor.Type() == DICT_BOOL
        && (int)claims.supervisor != 0;
}
