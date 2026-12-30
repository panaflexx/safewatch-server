#include "httpserve.h"
#include "sqlite.h"
#include "dict_types.h"

extern Sqlite* g_devices_db;
extern String g_sip_server;
extern int g_sip_verify_server;

[[HttpGet("/api/v1/speakers/{id}/config")]]
static Response* speaker_sip_config(Request* req) {
    int id = req->argInt("id");
    if (id <= 0) return resp_bad_request("positive speaker id required");
    try {
        owned auto rows = g_devices_db.Query(
            "SELECT ip_address,username,password,sip_extension FROM speakers WHERE id=?",
            "i", id);
        if (rows.Count() == 0) return resp_not_found("speaker");
        dict row = rows.Get(0);
        String server = (char*)row.ip_address;
        if (server.Empty()) server = g_sip_server;
        String username = (char*)row.username;
        String password = (char*)row.password;
        String extension = (char*)row.sip_extension;
        String transport = "wss";
        String path = "/ws";
        int port = 8089;
        String codecs = "opus/48000/2";
        String encryption = "dtls_srtp";
        bool verify = g_sip_verify_server != 0;
        dict body = {
            "server": server,
            "transport": transport,
            "port": port,
            "path": path,
            "username": username,
            "password": password,
            "sip_extension": extension,
            "audio_codecs": codecs,
            "media_encryption": encryption,
            "verify_server": verify
        };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
