#include "store.h"
#include <stdio.h>
#include <stdlib.h>

extern int RAND_bytes(unsigned char* output, int length);
extern int PKCS5_PBKDF2_HMAC(const char* password, int password_length,
                             const unsigned char* salt, int salt_length,
                             int iterations, const void* digest, int output_length,
                             unsigned char* output);
extern const void* EVP_sha256(void);
extern int auth_constant_time_equal(String left, String right);

#define PASSWORD_ITERATIONS 210000

static String hex_encode(const unsigned char* bytes, int length) {
    char alphabet[] = "0123456789abcdef";
    char output[length * 2 + 1];
    for (int i = 0; i < length; i++) {
        output[i * 2] = alphabet[(bytes[i] >> 4) & 15];
        output[i * 2 + 1] = alphabet[bytes[i] & 15];
    }
    output[length * 2] = 0;
    return f"{output}";
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(String text, unsigned char* output, int expected_length) {
    if ((char*)text == NULL || strlen((char*)text) != expected_length * 2) return 0;
    char* input = (char*)text;
    for (int i = 0; i < expected_length; i++) {
        int high = hex_value(input[i * 2]);
        int low = hex_value(input[i * 2 + 1]);
        if (high < 0 || low < 0) return 0;
        output[i] = (unsigned char)((high << 4) | low);
    }
    return 1;
}

static String hash_password(String password) {
    unsigned char salt[16];
    unsigned char hash[32];
    if (RAND_bytes(salt, 16) != 1) return NULL;
    if (PKCS5_PBKDF2_HMAC((char*)password, (int)strlen((char*)password),
        salt, 16, PASSWORD_ITERATIONS, EVP_sha256(), 32, hash) != 1) return NULL;
    String salt_hex = hex_encode(salt, 16);
    String hash_hex = hex_encode(hash, 32);
    return f"pbkdf2-sha256${PASSWORD_ITERATIONS}${salt_hex}${hash_hex}";
}

static int verify_password(String password, String encoded) {
    owned auto parts = encoded.Split("$");
    if (parts.Count() != 4 || parts.Get(0) != "pbkdf2-sha256") return 0;
    int iterations = atoi(parts.Get(1));
    if (iterations < 100000 || iterations > 2000000) return 0;
    unsigned char salt[16];
    unsigned char hash[32];
    if (!hex_decode(parts.Get(2), salt, 16)) return 0;
    if (PKCS5_PBKDF2_HMAC((char*)password, (int)strlen((char*)password),
        salt, 16, iterations, EVP_sha256(), 32, hash) != 1) return 0;
    String actual = hex_encode(hash, 32);
    return auth_constant_time_equal(actual, parts.Get(3));
}

static int username_ok(String username) {
    if ((char*)username == NULL || username.Empty() || username.Length() > 64) return 0;
    char* text = (char*)username;
    for (int i = 0; text[i] != 0; i++) {
        char c = text[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '@' || c == '-')
            continue;
        return 0;
    }
    return 1;
}

int sessions_verify_user(String username, String password) {
    if (!username_ok(username) || (char*)password == NULL || password.Empty()) return 0;
    owned auto rows = g_sessions_db.Query(
        "SELECT passwordHash,Active FROM users WHERE username=?", "s", (char*)username);
    if (rows.Count() == 0) return 0;
    dict user = rows.Get(0);
    if ((int)user.Active != 1) return 0;
    String encoded = (char*)user.passwordHash;
    return verify_password(password, encoded);
}

int sessions_seed_users(String users_json) {
    if ((char*)users_json == NULL || users_json.Empty()) return 0;
    dict users = json(users_json);
    if (users == 0 || users.Type() != DICT_ARRAY) {
        fprintf(stderr, "SAFEWATCH_LOCAL_USERS must be a JSON array\n");
        return 1;
    }
    try {
        for (dict user in users) {
            if (user.Type() != DICT_OBJECT || !session_nonempty_string(user.username)
                || !session_nonempty_string(user.displayName)
                || !session_nonempty_string(user.password)) {
                fprintf(stderr, "each local user needs username, displayName, and password\n");
                return 1;
            }
            String username = ((String)(char*)user.username).Trim();
            String display_name = ((String)(char*)user.displayName).Trim();
            String password = (char*)user.password;
            if (!username_ok(username) || display_name.Length() > 128 || password.Length() < 8) {
                fprintf(stderr, "invalid local user configuration\n");
                return 1;
            }
            bool supervisor = user.supervisor != 0 && user.supervisor.Type() == DICT_BOOL
                ? (int)user.supervisor != 0 : false;
            String encoded = hash_password(password);
            if ((char*)encoded == NULL) {
                fprintf(stderr, "password hashing failed\n");
                return 1;
            }
            g_sessions_db.Execute(
                "INSERT OR IGNORE INTO users(username,displayName,passwordHash,supervisor)"
                " VALUES(?,?,?,?)",
                "sssb", (char*)username, (char*)display_name, (char*)encoded, supervisor);
        }
        return 0;
    } catch (SqliteError e) {
        fprintf(stderr, "local user initialization failed: %s\n", e.Message);
        return 1;
    }
}

int sessions_user_is_supervisor(String username) {
    dict user = g_sessions_db.QueryOne(
        "SELECT supervisor FROM users WHERE username=? AND Active=1", "s", (char*)username);
    return user != 0 && (int)user.supervisor != 0;
}
