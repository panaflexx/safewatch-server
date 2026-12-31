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

static String g_devices_db_path = "";
static Sqlite* g_devices_mem_db = null;
static _Thread_local Sqlite* t_devices_db = null;
extern String g_devices_sessions_url;

Sqlite* devices_db() {
    if (g_devices_db_path == ":memory:") return g_devices_mem_db;
    if (t_devices_db == null) {
        t_devices_db = Sqlite.OpenOrThrow(g_devices_db_path);
        t_devices_db.Execute("PRAGMA busy_timeout=5000;");
    }
    return t_devices_db;
}

int devices_boot(String db_path) {
    try {
        g_devices_db_path = db_path;
        Sqlite* db = Sqlite.Open(db_path);
        if (db == null || !db.IsOpen) {
            delete db;
            fprintf(stderr, "cannot open devices database: %s\n", db_path);
            return 1;
        }
        if (db_path == ":memory:") g_devices_mem_db = db;
        else t_devices_db = db;
        db.Execute("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
        db.Execute(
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

static bool is_string(dict value) {
    return value != 0 && value.Type() == DICT_STRING;
}

static bool is_nonempty_string(dict value) {
    if (!is_string(value)) return false;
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
    if (value == null) return null;
    char* input = (char*)value;
    char output[18];
    char digits[12];
    int count = 0;
    for (int i = 0; input[i] != 0; i++) {
        char c = input[i];
        if (c == ':' || c == '-') continue;
        if (hex_value(c) < 0 || count >= 12) return null;
        digits[count++] = c;
    }
    if (count != 12) return null;
    int out = 0;
    for (int i = 0; i < 12; i++) {
        if (i > 0 && i % 2 == 0) output[out++] = ':';
        char c = digits[i];
        output[out++] = (c >= 'a' && c <= 'f') ? (char)(c - 32) : c;
    }
    return String.Copy(output, out);
}

static bool valid_ip(String value) {
    unsigned char address[16];
    if (value == null) return false;
    return inet_pton(2, value, address) == 1
        || inet_pton(10, value, address) == 1;
}

static bool valid_hostname(String value) {
    if (value == null) return false;
    const char* input = (char*)value;
    size_t length = strlen(input);
    if (length == 0 || length > 253) return false;
    size_t label_length = 0;
    for (size_t i = 0; i <= length; i++) {
        if (i == length || input[i] == '.') {
            if (label_length == 0 || label_length > 63) return false;
            if (input[i - label_length] == '-' || input[i - 1] == '-') return false;
            label_length = 0;
            continue;
        }
        char c = input[i];
        bool alphanumeric = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9');
        if (!alphanumeric && c != '-') return false;
        label_length++;
    }
    return true;
}

static bool valid_server(String value) {
    return valid_ip(value) || valid_hostname(value);
}

static bool valid_rtsp(String value) {
    return value.StartsWith("rtsp://") || value.StartsWith("rtsps://");
}

static dict camera_find(int id) {
    return devices_db().QueryOne(
        "SELECT " CAMERA_COLUMNS " FROM cameras WHERE id=?", "i", id);
}

static Response* camera_row(int id) {
    dict row = camera_find(id);
    if (row == 0) return resp_not_found(f"camera {id}");
    return resp_ok(row.Json());
}

static dict speaker_find(int id) {
    return devices_db().QueryOne(
        "SELECT " SPEAKER_COLUMNS " FROM speakers WHERE id=?", "i", id);
}

static Response* speaker_row(int id) {
    dict row = speaker_find(id);
    if (row == 0) return resp_not_found(f"speaker {id}");
    return resp_ok(row.Json());
}

[[HttpGet("/health")]]
static Response* devices_health(Request* req) {
    (void)req;
    try {
        devices_db().QueryOne("SELECT 1 AS ok");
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
        owned auto cameras = devices_db().Query(
            "SELECT " CAMERA_COLUMNS " FROM cameras ORDER BY id");
        owned auto speakers = devices_db().Query(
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
        dict cameras = devices_db().QueryOne("SELECT COUNT(*) AS count FROM cameras");
        dict speakers = devices_db().QueryOne("SELECT COUNT(*) AS count FROM speakers");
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
    int limit = req.argInt("limit");
    int offset = req.argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String mac = "";
    String requested_mac = req.arg("mac_address");
    if (requested_mac != null && !requested_mac.Empty()) {
        mac = normalize_mac(requested_mac);
        if (mac == null) return resp_bad_request("invalid MAC address");
    }
    try {
        owned auto rows = devices_db().Query(
            "SELECT " CAMERA_COLUMNS " FROM cameras"
            " WHERE (?='' OR mac_address=?) ORDER BY id LIMIT ? OFFSET ?",
            "ssii", mac, mac, limit, offset);
        dict count = devices_db().QueryOne(
            "SELECT COUNT(*) AS count FROM cameras WHERE (?='' OR mac_address=?)",
            "ss", mac, mac);
        dict body = { "total": (int)count.count, "cameras": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/cameras/{id}")]]
static Response* cameras_get(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) return resp_bad_request("positive camera id required");
    try {
        return camera_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/cameras")]]
static Response* cameras_create(Request* req) {
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (!is_nonempty_string(req.body.rtsp_url))
        return resp_bad_request("rtsp_url is required");
    if (req.body.username != 0 && !is_string(req.body.username))
        return resp_bad_request("username must be a string");
    if (req.body.password != 0 && !is_string(req.body.password))
        return resp_bad_request("password must be a string");
    if (!is_nonempty_string(req.body.mac_address))
        return resp_bad_request("mac_address is required");

    String rtsp_url = ((String)(char*)req.body.rtsp_url).Trim();
    if (!valid_rtsp(rtsp_url)) return resp_bad_request("rtsp_url must use rtsp:// or rtsps://");
    String username = optional_string(req.body.username, "");
    String password = optional_string(req.body.password, "");
    String mac = normalize_mac(((String)(char*)req.body.mac_address).Trim());
    if (mac == null) return resp_bad_request("invalid MAC address");

    try {
        if (devices_db().QueryOne("SELECT id FROM cameras WHERE mac_address=?", "s", mac) != 0)
            return resp_conflict("camera MAC address already exists");
        devices_db().Execute(
            "INSERT INTO cameras(rtsp_url,username,password,mac_address) VALUES(?,?,?,?)",
            "ssss", rtsp_url, username, password, mac);
        dict created = camera_find((int)devices_db().LastInsertRowId());
        return resp_created(created.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/cameras/{id}")]]
static Response* cameras_update(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) return resp_bad_request("positive camera id required");
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (req.body.rtsp_url != 0 && !is_nonempty_string(req.body.rtsp_url))
        return resp_bad_request("rtsp_url must be a non-empty string");
    if (req.body.username != 0 && !is_string(req.body.username))
        return resp_bad_request("username must be a string");
    if (req.body.password != 0 && !is_string(req.body.password))
        return resp_bad_request("password must be a string");
    if (req.body.mac_address != 0 && !is_nonempty_string(req.body.mac_address))
        return resp_bad_request("mac_address must be a non-empty string");

    try {
        dict current = devices_db().QueryOne("SELECT * FROM cameras WHERE id=?", "i", id);
        if (current == 0) return resp_not_found(f"camera {id}");
        String rtsp_url = optional_string(req.body.rtsp_url, (char*)current.rtsp_url).Trim();
        if (!valid_rtsp(rtsp_url)) return resp_bad_request("rtsp_url must use rtsp:// or rtsps://");
        String username = optional_string(req.body.username, (char*)current.username);
        String password = optional_string(req.body.password, (char*)current.password);
        String mac_input = optional_string(req.body.mac_address, (char*)current.mac_address);
        String mac = normalize_mac(mac_input.Trim());
        if (mac == null) return resp_bad_request("invalid MAC address");

        if (devices_db().QueryOne(
                "SELECT id FROM cameras WHERE mac_address=? AND id<>?", "si", mac, id) != 0)
            return resp_conflict("camera MAC address already exists");
        devices_db().Execute(
            "UPDATE cameras SET rtsp_url=?,username=?,password=?,mac_address=?,"
            "updated_at=" NOW_UTC " WHERE id=?",
            "ssssi", rtsp_url, username, password, mac, id);
        return camera_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/cameras/{id}")]]
static Response* cameras_delete(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) return resp_bad_request("positive camera id required");
    try {
        if (devices_db().Execute("DELETE FROM cameras WHERE id=?", "i", id) == 0)
            return resp_not_found(f"camera {id}");
        return new Response(204, "No Content", "");
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/speakers")]]
static Response* speakers_list(Request* req) {
    int limit = req.argInt("limit");
    int offset = req.argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String mac = "";
    String requested_mac = req.arg("mac_address");
    if (requested_mac != null && !requested_mac.Empty()) {
        mac = normalize_mac(requested_mac);
        if (mac == null) return resp_bad_request("invalid MAC address");
    }
    try {
        owned auto rows = devices_db().Query(
            "SELECT " SPEAKER_COLUMNS " FROM speakers"
            " WHERE (?='' OR mac_address=?) ORDER BY id LIMIT ? OFFSET ?",
            "ssii", mac, mac, limit, offset);
        dict count = devices_db().QueryOne(
            "SELECT COUNT(*) AS count FROM speakers WHERE (?='' OR mac_address=?)",
            "ss", mac, mac);
        dict body = { "total": (int)count.count, "speakers": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/speakers/{id}")]]
static Response* speakers_get(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) return resp_bad_request("positive speaker id required");
    try {
        return speaker_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/speakers")]]
static Response* speakers_create(Request* req) {
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (!is_nonempty_string(req.body.ip_address))
        return resp_bad_request("ip_address is required");
    if (req.body.username != 0 && !is_string(req.body.username))
        return resp_bad_request("username must be a string");
    if (req.body.password != 0 && !is_string(req.body.password))
        return resp_bad_request("password must be a string");
    if (!is_nonempty_string(req.body.sip_extension))
        return resp_bad_request("sip_extension is required");
    if (!is_nonempty_string(req.body.mac_address))
        return resp_bad_request("mac_address is required");

    String ip_address = ((String)(char*)req.body.ip_address).Trim();
    if (!valid_server(ip_address)) return resp_bad_request("invalid IP address or hostname");
    String username = optional_string(req.body.username, "");
    String password = optional_string(req.body.password, "");
    String sip_extension = ((String)(char*)req.body.sip_extension).Trim();
    if (sip_extension.Length() > 64) return resp_bad_request("sip_extension is too long");
    String mac = normalize_mac(((String)(char*)req.body.mac_address).Trim());
    if (mac == null) return resp_bad_request("invalid MAC address");

    try {
        if (devices_db().QueryOne("SELECT id FROM speakers WHERE mac_address=?", "s", mac) != 0)
            return resp_conflict("speaker MAC address already exists");
        devices_db().Execute(
            "INSERT INTO speakers(ip_address,username,password,sip_extension,mac_address)"
            " VALUES(?,?,?,?,?)",
            "sssss", ip_address, username, password, sip_extension, mac);
        dict created = speaker_find((int)devices_db().LastInsertRowId());
        return resp_created(created.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/speakers/{id}")]]
static Response* speakers_update(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) return resp_bad_request("positive speaker id required");
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    if (req.body.ip_address != 0 && !is_nonempty_string(req.body.ip_address))
        return resp_bad_request("ip_address must be a non-empty string");
    if (req.body.username != 0 && !is_string(req.body.username))
        return resp_bad_request("username must be a string");
    if (req.body.password != 0 && !is_string(req.body.password))
        return resp_bad_request("password must be a string");
    if (req.body.sip_extension != 0 && !is_nonempty_string(req.body.sip_extension))
        return resp_bad_request("sip_extension must be a non-empty string");
    if (req.body.mac_address != 0 && !is_nonempty_string(req.body.mac_address))
        return resp_bad_request("mac_address must be a non-empty string");

    try {
        dict current = devices_db().QueryOne("SELECT * FROM speakers WHERE id=?", "i", id);
        if (current == 0) return resp_not_found(f"speaker {id}");
        String ip_address = optional_string(req.body.ip_address, (char*)current.ip_address).Trim();
        if (!valid_server(ip_address)) return resp_bad_request("invalid IP address or hostname");
        String username = optional_string(req.body.username, (char*)current.username);
        String password = optional_string(req.body.password, (char*)current.password);
        String sip_extension = optional_string(
            req.body.sip_extension, (char*)current.sip_extension).Trim();
        if (sip_extension.Length() > 64) return resp_bad_request("sip_extension is too long");
        String mac_input = optional_string(req.body.mac_address, (char*)current.mac_address);
        String mac = normalize_mac(mac_input.Trim());
        if (mac == null) return resp_bad_request("invalid MAC address");

        if (devices_db().QueryOne(
                "SELECT id FROM speakers WHERE mac_address=? AND id<>?", "si", mac, id) != 0)
            return resp_conflict("speaker MAC address already exists");
        devices_db().Execute(
            "UPDATE speakers SET ip_address=?,username=?,password=?,sip_extension=?,mac_address=?,"
            "updated_at=" NOW_UTC " WHERE id=?",
            "sssssi", ip_address, username, password, sip_extension, mac, id);
        return speaker_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/speakers/{id}")]]
static Response* speakers_delete(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) return resp_bad_request("positive speaker id required");
    try {
        if (devices_db().Execute("DELETE FROM speakers WHERE id=?", "i", id) == 0)
            return resp_not_found(f"speaker {id}");
        return new Response(204, "No Content", "");
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
