#include "httpserve.h"
#include "httpclient.h"
#include "dict_types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int auth_bearer_valid(String authorization, String secret);
extern int auth_constant_time_equal(String left, String right);
extern String jwt_create(String subject, String secret, int lifetime_seconds);

String g_devices_url = "http://127.0.0.1:8081";
String g_admissions_url = "http://127.0.0.1:8082";
String g_sessions_url = "http://127.0.0.1:8083";
String g_jwt_secret = "";
String g_api_key = "";
int g_token_ttl = 3600;

static String env_or(char* name, String fallback) {
    String value = getenv(name);
    if ((char*)value == NULL || ((char*)value)[0] == 0) return fallback;
    return value;
}

static String request_payload(Request* req) {
    if (req->raw_body != NULL && req->body_len > 0) return f"{req->raw_body}";
    if (req->body != 0) return req->body.Json();
    return "";
}

static Response* unauthorized() {
    return new Response(401, "Unauthorized", "{\"error\":\"valid bearer token required\"}");
}

static Response* unavailable() {
    return new Response(502, "Bad Gateway", "{\"error\":\"upstream service unavailable\"}");
}

static Response* proxy_service(Request* req, String base_url) {
    String target = base_url + req->path;
    if (!req->query.Empty()) target = target + "?" + req->query;
    String payload = request_payload(req);
    owned auto headers = new List<String>();
    headers.Add("Content-Type: application/json");
    headers.Add("Connection: close");
    String authorization = req->header("Authorization");
    if ((char*)authorization != NULL) headers.Add("Authorization: " + authorization);
    owned HttpResponse* upstream = Http.Request(
        (char*)req->method, (char*)target, headers, (char*)payload);
    if (upstream.status == 0) return unavailable();
    return new Response(upstream.status, upstream.statusText, upstream.body);
}

[[HttpPost("/api/v1/auth/token")]]
static Response* gateway_token(Request* req) {
    String supplied_key = req->header("X-API-Key");
    if ((char*)supplied_key == NULL && req->body != 0
        && req->body.api_key != 0 && req->body.api_key.Type() == DICT_STRING)
        supplied_key = (char*)req->body.api_key;
    if (!auth_constant_time_equal(supplied_key, g_api_key))
        return new Response(401, "Unauthorized", "{\"error\":\"invalid API key\"}");

    String token = jwt_create("safewatch-admin", g_jwt_secret, g_token_ttl);
    if ((char*)token == NULL) return resp_500("token creation failed");
    dict body = {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": g_token_ttl
    };
    return resp_ok(body.Json());
}

[[HttpGet("/health")]]
static Response* gateway_health(Request* req) {
    (void)req;
    owned auto headers = new List<String>();
    headers.Add("Connection: close");
    owned HttpResponse* devices = Http.Get(g_devices_url + "/health", headers);
    owned HttpResponse* admissions = Http.Get(g_admissions_url + "/health", headers);
    owned HttpResponse* sessions = Http.Get(g_sessions_url + "/health", headers);
    bool ok = devices.Ok() && admissions.Ok() && sessions.Ok();
    dict devices_body;
    if (devices.status != 0) devices_body = devices.AsDict();
    if (devices_body == 0 || devices_body.Type() != DICT_OBJECT)
        devices_body = { "ok": false, "status": devices.status };
    dict admissions_body;
    if (admissions.status != 0) admissions_body = admissions.AsDict();
    if (admissions_body == 0 || admissions_body.Type() != DICT_OBJECT)
        admissions_body = { "ok": false, "status": admissions.status };
    dict sessions_body;
    if (sessions.status != 0) sessions_body = sessions.AsDict();
    if (sessions_body == 0 || sessions_body.Type() != DICT_OBJECT)
        sessions_body = { "ok": false, "status": sessions.status };
    dict body = {
        "ok": ok,
        "service": "safewatch-gateway",
        "devices": devices_body,
        "admissions": admissions_body,
        "sessions": sessions_body
    };
    return new Response(ok ? 200 : 503, ok ? "OK" : "Service Unavailable", body.Json());
}

[[HttpGet("/api/v1")]]
static Response* gateway_index(Request* req) {
    (void)req;
    dict body = {
        "service": "safewatch-gateway",
        "version": "v1",
        "resources": ["devices", "cameras", "speakers", "patients", "admissions", "contacts", "session"]
    };
    return resp_ok(body.Json());
}

Response* app_handle(Request* req) {
    if (req->path == "/api/v1/auth/token") return route_dispatch(req);
    if (req->path == "/api/v1/auth/login") return proxy_service(req, g_sessions_url);
    if (req->path.StartsWith("/api/")
        && !auth_bearer_valid(req->header("Authorization"), g_jwt_secret))
        return unauthorized();
    if (req->path.StartsWith("/api/v1/auth/") || req->path == "/api/v1/session"
        || req->path.StartsWith("/api/v1/sessions"))
        return proxy_service(req, g_sessions_url);
    if (req->path.StartsWith("/api/v1/devices")
        || req->path.StartsWith("/api/v1/cameras")
        || req->path.StartsWith("/api/v1/speakers"))
        return proxy_service(req, g_devices_url);
    if (req->path.StartsWith("/api/v1/patients")
        || req->path.StartsWith("/api/v1/admissions")
        || req->path.StartsWith("/api/v1/contacts"))
        return proxy_service(req, g_admissions_url);
    return route_dispatch(req);
}

int main(int argc, char** argv) {
    int port = atoi(env_or("PORT", "8080"));
    g_devices_url = env_or("SAFEWATCH_DEVICES_URL", g_devices_url);
    g_admissions_url = env_or("SAFEWATCH_ADMISSIONS_URL", g_admissions_url);
    g_sessions_url = env_or("SAFEWATCH_SESSIONS_URL", g_sessions_url);
    g_jwt_secret = env_or("SAFEWATCH_JWT_SECRET", "");
    g_api_key = env_or("SAFEWATCH_API_KEY", "");
    g_token_ttl = atoi(env_or("SAFEWATCH_JWT_TTL", "3600"));
    if (strlen((char*)g_jwt_secret) < 32) {
        fprintf(stderr, "SAFEWATCH_JWT_SECRET must contain at least 32 bytes\n");
        return 2;
    }
    if (strlen((char*)g_api_key) < 16) {
        fprintf(stderr, "SAFEWATCH_API_KEY must contain at least 16 bytes\n");
        return 2;
    }
    if (g_token_ttl < 300 || g_token_ttl > 86400) {
        fprintf(stderr, "SAFEWATCH_JWT_TTL must be between 300 and 86400 seconds\n");
        return 2;
    }

    for (int i = 1; i < argc; i++) {
        String arg = argv[i];
        if (arg.StartsWith("--port="))
            port = atoi(arg.Substr(7, (int)arg.Length() - 7));
        else if (arg.StartsWith("--devices-url="))
            g_devices_url = arg.Substr(14, (int)arg.Length() - 14);
        else if (arg.StartsWith("--admissions-url="))
            g_admissions_url = arg.Substr(17, (int)arg.Length() - 17);
        else if (arg.StartsWith("--sessions-url="))
            g_sessions_url = arg.Substr(15, (int)arg.Length() - 15);
        else {
            fprintf(stderr, "usage: safewatch-gateway [--port=8080] [--devices-url=http://127.0.0.1:8081] [--admissions-url=http://127.0.0.1:8082] [--sessions-url=http://127.0.0.1:8083]\n");
            return 2;
        }
    }
    if (port < 1 || port > 65535) {
        fprintf(stderr, "invalid port: %d\n", port);
        return 2;
    }
    while (g_devices_url.EndsWith("/"))
        g_devices_url = g_devices_url.Substr(0, (int)g_devices_url.Length() - 1);
    while (g_admissions_url.EndsWith("/"))
        g_admissions_url = g_admissions_url.Substr(0, (int)g_admissions_url.Length() - 1);
    while (g_sessions_url.EndsWith("/"))
        g_sessions_url = g_sessions_url.Substr(0, (int)g_sessions_url.Length() - 1);
    if (g_devices_url.Empty() || g_admissions_url.Empty() || g_sessions_url.Empty()) {
        fprintf(stderr, "upstream service URLs cannot be empty\n");
        return 2;
    }

    printf("SafeWatch gateway listening on http://127.0.0.1:%d\n", port);
    printf("  devices: %s\n", g_devices_url);
    printf("  admissions: %s\n", g_admissions_url);
    printf("  sessions: %s\n", g_sessions_url);
    fflush(stdout);
    return serve(port);
}
