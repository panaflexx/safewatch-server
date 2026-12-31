#include "httpserve.h"
#include "sqlite.h"
#include "dict_types.h"

extern Sqlite* devices_db();
extern String g_sip_server;
extern int g_sip_verify_server;

[[HttpGet("/api/v1/speakers/{id}/config")]]
static Response* speaker_sip_config(Request* req) {
    int id = req.argInt("id");
    if (id <= 0) throw HttpError.BadRequest("positive speaker id required");
    dict p = { "id": id };
    dict row = devices_db().QueryOne(
        "SELECT ip_address,username,password,sip_extension FROM speakers WHERE id=@id", p);
    if (row == 0) throw HttpError.NotFound("speaker");
    String server = (char*)row.ip_address;
    if (server.Empty()) server = g_sip_server;
    String username = (char*)row.username;
    String password = (char*)row.password;
    String extension = (char*)row.sip_extension;
    bool verify = g_sip_verify_server != 0;
    dict body = {
        "server": server,
        "transport": "wss",
        "port": 8089,
        "path": "/ws",
        "username": username,
        "password": password,
        "sip_extension": extension,
        "audio_codecs": "opus/48000/2",
        "media_encryption": "dtls_srtp",
        "verify_server": verify
    };
    return Results.Ok(body);
}
