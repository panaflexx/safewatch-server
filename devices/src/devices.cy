#include "httpserve.h"
#include "sqlite.h"
#include "dict_types.h"
#include "scoped_auth.h"
#include <stdio.h>
#include <string.h>

extern int inet_pton(int af, const char* src, void* dst);

#define CAMERA_COLUMNS "id,rtsp_url,username,mac_address,created_at,updated_at"
#define SPEAKER_COLUMNS "id,ip_address,username,sip_extension,mac_address,created_at,updated_at"
#define NOW_UTC "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

Sqlite* g_devices_db = NULL;
extern String g_devices_sessions_url;

int devices_boot(String db_path) {
    try {
        g_devices_db = Sqlite.Open(db_path);
        if (g_devices_db == NULL || !g_devices_db.IsOpen) {
            fprintf(stderr, "cannot open devices database: %s\n", db_path);
            return 1;
        }
        g_devices_db.Execute("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
        g_devices_db.Execute(
            "CREATE TABLE IF NOT EXISTS cameras ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " rtsp_url TEXT NOT NULL,"
            " username TEXT NOT NULL DEFAULT '',"
            " password TEXT NOT NULL DEFAULT '',"
            " mac_address TEXT NOT NULL UNIQUE,"
            " created_at TEXT NOT NULL DEFAULT (" NOW_UTC "),"
            " updated_at TEXT NOT NULL DEFAULT (" NOW_UTC "));"
            "CREATE TABLE IF NOT EXISTS speakers ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ip_address TEXT NOT NULL,"
            " username TEXT NOT NULL DEFAULT '',"
            " password TEXT NOT NULL DEFAULT '',"
            " sip_extension TEXT NOT NULL,"
            " mac_address TEXT NOT NULL UNIQUE,"
            " created_at TEXT NOT NULL DEFAULT (" NOW_UTC "),"
            " updated_at TEXT NOT NULL DEFAULT (" NOW_UTC "));");
        return 0;
    } catch (SqliteError e) {
        fprintf(stderr, "devices database initialization failed: %s\n", e.Message);
        return 1;
    }
}

static int is_string(dict value) {
    return value != 0 && value.Type() == DICT_STRING;
}

static int is_nonempty_string(dict value) {
    if (!is_string(value)) return 0;
    String text = (char*)value;
    return !text.Trim().Empty();
}

static String optional_string(dict value, String fallback) {
    return is_string(value) ? (char*)value : fallback;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static String normalize_mac(String value) {
    if ((char*)value == NULL) return NULL;
    char* input = (char*)value;
    char output[18];
    char digits[12];
    int count = 0;
    for (int i = 0; input[i] != 0; i++) {
        char c = input[i];
        if (c == ':' || c == '-') continue;
        if (hex_value(c) < 0 || count >= 12) return NULL;
        digits[count++] = c;
    }
    if (count != 12) return NULL;
    int out = 0;
    for (int i = 0; i < 12; i++) {
        if (i > 0 && i % 2 == 0) output[out++] = ':';
        char c = digits[i];
        output[out++] = (c >= 'a' && c <= 'f') ? (char)(c - 32) : c;
    }
    output[out] = 0;
    return f"{output}";
}

static int valid_ip(String value) {
    unsigned char address[16];
    if ((char*)value == NULL) return 0;
    return inet_pton(2, (char*)value, address) == 1
        || inet_pton(10, (char*)value, address) == 1;
}

static int valid_hostname(String value) {
    const char* input = (char*)value;
    if (input == NULL) return 0;
    size_t length = strlen(input);
    if (length == 0 || length > 253) return 0;
    size_t label_length = 0;
    for (size_t i = 0; i <= length; i++) {
        if (i == length || input[i] == '.') {
            if (label_length == 0 || label_length > 63) return 0;
            if (input[i - label_length] == '-' || input[i - 1] == '-') return 0;
            label_length = 0;
            continue;
        }
        char c = input[i];
        int alphanumeric = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9');
        if (!alphanumeric && c != '-') return 0;
        label_length++;
    }
    return 1;
}

static int valid_server(String value) {
    return valid_ip(value) || valid_hostname(value);
}

static int valid_rtsp(String value) {
    return value.StartsWith("rtsp://") || value.StartsWith("rtsps://");
}

static int valid_id(Request* req) {
    return req->argInt("id");
}

static Response* camera_row(int id) {
    owned auto rows = g_devices_db.Query(
        "SELECT " CAMERA_COLUMNS " FROM cameras WHERE id=?", "i", id);
    if (rows.Count() == 0) return resp_not_found(f"camera {id}");
    return resp_ok(rows.Get(0).Json());
}

static Response* speaker_row(int id) {
    owned auto rows = g_devices_db.Query(
        "SELECT " SPEAKER_COLUMNS " FROM speakers WHERE id=?", "i", id);
    if (rows.Count() == 0) return resp_not_found(f"speaker {id}");
    return resp_ok(rows.Get(0).Json());
}

[[HttpGet("/health")]]
static Response* devices_health(Request* req) {
    (void)req;
    try {
        dict check = g_devices_db.QueryOne("SELECT 1 AS ok");
        dict body = { "ok": true, "service": "safewatch-devices" };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database unavailable");
    }
}

[[HttpGet("/api/v1/devices")]]
static Response* devices_list(Request* req) {
    (void)req;
    try {
        owned auto cameras = g_devices_db.Query(
            "SELECT " CAMERA_COLUMNS " FROM cameras ORDER BY id");
        owned auto speakers = g_devices_db.Query(
            "SELECT " SPEAKER_COLUMNS " FROM speakers ORDER BY id");
        dict body = {
            "total": cameras.Count() + speakers.Count(),
            "cameras": cameras.ToDict(),
            "speakers": speakers.ToDict()
        };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/devices/summary")]]
static Response* devices_summary(Request* req) {
    (void)req;
    try {
        dict cameras = g_devices_db.QueryOne("SELECT COUNT(*) AS count FROM cameras");
        dict speakers = g_devices_db.QueryOne("SELECT COUNT(*) AS count FROM speakers");
        int camera_count = (int)cameras.count;
        int speaker_count = (int)speakers.count;
        dict body = {
            "total": camera_count + speaker_count,
            "cameras": camera_count,
            "speakers": speaker_count
        };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/cameras")]]
static Response* cameras_list(Request* req) {
    int limit = req->argInt("limit");
    int offset = req->argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String mac = "";
    String requested_mac = req->arg("mac_address");
    if ((char*)requested_mac != NULL && !requested_mac.Empty()) {
        mac = normalize_mac(requested_mac);
        if ((char*)mac == NULL) return resp_bad_request("invalid MAC address");
    }
    try {
        owned auto rows = g_devices_db.Query(
            "SELECT " CAMERA_COLUMNS " FROM cameras"
            " WHERE (?='' OR mac_address=?) ORDER BY id LIMIT ? OFFSET ?",
            "ssii", (char*)mac, (char*)mac, limit, offset);
        dict count = g_devices_db.QueryOne(
            "SELECT COUNT(*) AS count FROM cameras WHERE (?='' OR mac_address=?)",
            "ss", (char*)mac, (char*)mac);
        dict body = { "total": (int)count.count, "cameras": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/cameras/{id}")]]
static Response* cameras_get(Request* req) {
    int id = valid_id(req);
    if (id <= 0) return resp_bad_request("positive camera id required");
    try {
        return camera_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/cameras")]]
static Response* cameras_create(Request* req) {
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (!is_nonempty_string(req->body.rtsp_url))
        return resp_bad_request("rtsp_url is required");
    if (req->body.username != 0 && !is_string(req->body.username))
        return resp_bad_request("username must be a string");
    if (req->body.password != 0 && !is_string(req->body.password))
        return resp_bad_request("password must be a string");
    if (!is_nonempty_string(req->body.mac_address))
        return resp_bad_request("mac_address is required");

    String rtsp_url = ((String)(char*)req->body.rtsp_url).Trim();
    if (!valid_rtsp(rtsp_url)) return resp_bad_request("rtsp_url must use rtsp:// or rtsps://");
    String username = optional_string(req->body.username, "");
    String password = optional_string(req->body.password, "");
    String mac = normalize_mac(((String)(char*)req->body.mac_address).Trim());
    if ((char*)mac == NULL) return resp_bad_request("invalid MAC address");

    try {
        owned auto duplicate = g_devices_db.Query(
            "SELECT id FROM cameras WHERE mac_address=?", "s", (char*)mac);
        if (duplicate.Count() != 0) return resp_conflict("camera MAC address already exists");
        g_devices_db.Execute(
            "INSERT INTO cameras(rtsp_url,username,password,mac_address) VALUES(?,?,?,?)",
            "ssss", (char*)rtsp_url, (char*)username, (char*)password, (char*)mac);
        owned Response* created = camera_row((int)g_devices_db.LastInsertRowId());
        return resp_created(created.body);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/cameras/{id}")]]
static Response* cameras_update(Request* req) {
    int id = valid_id(req);
    if (id <= 0) return resp_bad_request("positive camera id required");
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (req->body.rtsp_url != 0 && !is_nonempty_string(req->body.rtsp_url))
        return resp_bad_request("rtsp_url must be a non-empty string");
    if (req->body.username != 0 && !is_string(req->body.username))
        return resp_bad_request("username must be a string");
    if (req->body.password != 0 && !is_string(req->body.password))
        return resp_bad_request("password must be a string");
    if (req->body.mac_address != 0 && !is_nonempty_string(req->body.mac_address))
        return resp_bad_request("mac_address must be a non-empty string");

    try {
        owned auto current_rows = g_devices_db.Query("SELECT * FROM cameras WHERE id=?", "i", id);
        if (current_rows.Count() == 0) return resp_not_found(f"camera {id}");
        dict current = current_rows.Get(0);
        String rtsp_url = optional_string(req->body.rtsp_url, (char*)current.rtsp_url).Trim();
        if (!valid_rtsp(rtsp_url)) return resp_bad_request("rtsp_url must use rtsp:// or rtsps://");
        String username = optional_string(req->body.username, (char*)current.username);
        String password = optional_string(req->body.password, (char*)current.password);
        String mac_input = optional_string(req->body.mac_address, (char*)current.mac_address);
        String mac = normalize_mac(mac_input.Trim());
        if ((char*)mac == NULL) return resp_bad_request("invalid MAC address");

        owned auto duplicate = g_devices_db.Query(
            "SELECT id FROM cameras WHERE mac_address=? AND id<>?", "si", (char*)mac, id);
        if (duplicate.Count() != 0) return resp_conflict("camera MAC address already exists");
        g_devices_db.Execute(
            "UPDATE cameras SET rtsp_url=?,username=?,password=?,mac_address=?,"
            "updated_at=" NOW_UTC " WHERE id=?",
            "ssssi", (char*)rtsp_url, (char*)username, (char*)password, (char*)mac, id);
        return camera_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/cameras/{id}")]]
static Response* cameras_delete(Request* req) {
    int id = valid_id(req);
    if (id <= 0) return resp_bad_request("positive camera id required");
    try {
        if (g_devices_db.Execute("DELETE FROM cameras WHERE id=?", "i", id) == 0)
            return resp_not_found(f"camera {id}");
        return new Response(204, "No Content", "");
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/speakers")]]
static Response* speakers_list(Request* req) {
    int limit = req->argInt("limit");
    int offset = req->argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String mac = "";
    String requested_mac = req->arg("mac_address");
    if ((char*)requested_mac != NULL && !requested_mac.Empty()) {
        mac = normalize_mac(requested_mac);
        if ((char*)mac == NULL) return resp_bad_request("invalid MAC address");
    }
    try {
        owned auto rows = g_devices_db.Query(
            "SELECT " SPEAKER_COLUMNS " FROM speakers"
            " WHERE (?='' OR mac_address=?) ORDER BY id LIMIT ? OFFSET ?",
            "ssii", (char*)mac, (char*)mac, limit, offset);
        dict count = g_devices_db.QueryOne(
            "SELECT COUNT(*) AS count FROM speakers WHERE (?='' OR mac_address=?)",
            "ss", (char*)mac, (char*)mac);
        dict body = { "total": (int)count.count, "speakers": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/speakers/{id}")]]
static Response* speakers_get(Request* req) {
    int id = valid_id(req);
    if (id <= 0) return resp_bad_request("positive speaker id required");
    try {
        return speaker_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/speakers")]]
static Response* speakers_create(Request* req) {
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (!is_nonempty_string(req->body.ip_address))
        return resp_bad_request("ip_address is required");
    if (req->body.username != 0 && !is_string(req->body.username))
        return resp_bad_request("username must be a string");
    if (req->body.password != 0 && !is_string(req->body.password))
        return resp_bad_request("password must be a string");
    if (!is_nonempty_string(req->body.sip_extension))
        return resp_bad_request("sip_extension is required");
    if (!is_nonempty_string(req->body.mac_address))
        return resp_bad_request("mac_address is required");

    String ip_address = ((String)(char*)req->body.ip_address).Trim();
    if (!valid_server(ip_address)) return resp_bad_request("invalid IP address or hostname");
    String username = optional_string(req->body.username, "");
    String password = optional_string(req->body.password, "");
    String sip_extension = ((String)(char*)req->body.sip_extension).Trim();
    if (sip_extension.Length() > 64) return resp_bad_request("sip_extension is too long");
    String mac = normalize_mac(((String)(char*)req->body.mac_address).Trim());
    if ((char*)mac == NULL) return resp_bad_request("invalid MAC address");

    try {
        owned auto duplicate = g_devices_db.Query(
            "SELECT id FROM speakers WHERE mac_address=?", "s", (char*)mac);
        if (duplicate.Count() != 0) return resp_conflict("speaker MAC address already exists");
        g_devices_db.Execute(
            "INSERT INTO speakers(ip_address,username,password,sip_extension,mac_address)"
            " VALUES(?,?,?,?,?)",
            "sssss", (char*)ip_address, (char*)username, (char*)password,
            (char*)sip_extension, (char*)mac);
        owned Response* created = speaker_row((int)g_devices_db.LastInsertRowId());
        return resp_created(created.body);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/speakers/{id}")]]
static Response* speakers_update(Request* req) {
    int id = valid_id(req);
    if (id <= 0) return resp_bad_request("positive speaker id required");
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (req->body.ip_address != 0 && !is_nonempty_string(req->body.ip_address))
        return resp_bad_request("ip_address must be a non-empty string");
    if (req->body.username != 0 && !is_string(req->body.username))
        return resp_bad_request("username must be a string");
    if (req->body.password != 0 && !is_string(req->body.password))
        return resp_bad_request("password must be a string");
    if (req->body.sip_extension != 0 && !is_nonempty_string(req->body.sip_extension))
        return resp_bad_request("sip_extension must be a non-empty string");
    if (req->body.mac_address != 0 && !is_nonempty_string(req->body.mac_address))
        return resp_bad_request("mac_address must be a non-empty string");

    try {
        owned auto current_rows = g_devices_db.Query("SELECT * FROM speakers WHERE id=?", "i", id);
        if (current_rows.Count() == 0) return resp_not_found(f"speaker {id}");
        dict current = current_rows.Get(0);
        String ip_address = optional_string(req->body.ip_address, (char*)current.ip_address).Trim();
        if (!valid_server(ip_address)) return resp_bad_request("invalid IP address or hostname");
        String username = optional_string(req->body.username, (char*)current.username);
        String password = optional_string(req->body.password, (char*)current.password);
        String sip_extension = optional_string(
            req->body.sip_extension, (char*)current.sip_extension).Trim();
        if (sip_extension.Length() > 64) return resp_bad_request("sip_extension is too long");
        String mac_input = optional_string(req->body.mac_address, (char*)current.mac_address);
        String mac = normalize_mac(mac_input.Trim());
        if ((char*)mac == NULL) return resp_bad_request("invalid MAC address");

        owned auto duplicate = g_devices_db.Query(
            "SELECT id FROM speakers WHERE mac_address=? AND id<>?", "si", (char*)mac, id);
        if (duplicate.Count() != 0) return resp_conflict("speaker MAC address already exists");
        g_devices_db.Execute(
            "UPDATE speakers SET ip_address=?,username=?,password=?,sip_extension=?,mac_address=?,"
            "updated_at=" NOW_UTC " WHERE id=?",
            "sssssi", (char*)ip_address, (char*)username, (char*)password,
            (char*)sip_extension, (char*)mac, id);
        return speaker_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/speakers/{id}")]]
static Response* speakers_delete(Request* req) {
    int id = valid_id(req);
    if (id <= 0) return resp_bad_request("positive speaker id required");
    try {
        if (g_devices_db.Execute("DELETE FROM speakers WHERE id=?", "i", id) == 0)
            return resp_not_found(f"speaker {id}");
        return new Response(204, "No Content", "");
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
