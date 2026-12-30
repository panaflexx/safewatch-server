#include "httpserve.h"
#include "httpclient.h"
#include "scoped_auth.h"
#include "file.h"
#include <stdio.h>
#include <stdlib.h>

extern int devices_boot(String db_path);
extern int auth_bearer_valid(String authorization, String secret);

String g_jwt_secret = "";
String g_devices_sessions_url = "http://127.0.0.1:8083";
String g_devices_admissions_url = "http://127.0.0.1:8082";
String g_sip_server = "elprado.local";
int g_sip_verify_server = 0;

static Response* unauthorized() {
    return new Response(401, "Unauthorized", "{\"error\":\"valid bearer token required\"}");
}

static int load_assigned_devices(String authorization, List<String>* devices) {
    dict assignments = scoped_assignments(authorization, g_devices_sessions_url);
    if (assignments == 0) return 0;
    for (dict assignment in assignments) {
        String admission_id = (char*)assignment.patientId;
        if ((char*)admission_id == NULL) continue;
        owned auto headers = new List<String>();
        headers.Add("Authorization: " + authorization);
        headers.Add("Connection: close");
        owned HttpResponse* response = Http.Get(
            g_devices_admissions_url + "/api/v1/admissions/" + admission_id, headers);
        if (!response.Ok()) return 0;
        dict admission = response.AsDict();
        if (admission.DeviceId.Type() == DICT_STRING) {
            String device = (char*)admission.DeviceId;
            if (!device.Empty()) devices.Add(device);
        }
    }
    return 1;
}

static int device_assigned(List<String>* devices, String id, String mac) {
    for (String assigned in devices)
        if ((char*)id != NULL && assigned == id) return 1;
        else if ((char*)mac != NULL && assigned == mac) return 1;
    return 0;
}

static void filter_device_collection(dict body, const char* key, List<String>* devices) {
    dict source = body[key];
    if (source == 0 || source.Type() != DICT_ARRAY) return;
    owned auto visible = new List<dict>();
    for (dict item in source) {
        String id = f"{(int)item.id}";
        String mac = (char*)item.mac_address;
        if (device_assigned(devices, id, mac)) visible.Add(item);
    }
    body[key] = visible.ToDict();
    body.total = visible.Count();
}

static Response* scope_device_response(Request* req, owned Response* response) {
    if (!req->path.StartsWith("/api/") || response.status != 200) return move response;
    if (req->path.EndsWith("/config")) return move response;
    String authorization = req->header("Authorization");
    if (scoped_is_supervisor(authorization, g_jwt_secret)) return move response;
    if (req->path == "/api/v1/devices/summary") {
        delete response;
        return scoped_forbidden();
    }
    owned auto devices = new List<String>();
    if (!load_assigned_devices(authorization, devices)) return resp_500("session roster unavailable");
    dict body = json(response.body);
    if (body == 0 || body.Type() != DICT_OBJECT) return move response;
    if (req->path == "/api/v1/devices") {
        int camera_count = 0;
        int speaker_count = 0;
        filter_device_collection(body, "cameras", devices);
        camera_count = (int)body.total;
        filter_device_collection(body, "speakers", devices);
        speaker_count = (int)body.total;
        body.total = camera_count + speaker_count;
    } else if (req->path == "/api/v1/cameras")
        filter_device_collection(body, "cameras", devices);
    else if (req->path == "/api/v1/speakers")
        filter_device_collection(body, "speakers", devices);
    else if (req->path.StartsWith("/api/v1/cameras/")
        || req->path.StartsWith("/api/v1/speakers/")) {
        String id = f"{(int)body.id}";
        String mac = (char*)body.mac_address;
        if (!device_assigned(devices, id, mac)) {
            delete response;
            return resp_not_found("device");
        }
    }
    response.body = body.Json();
    return move response;
}

static Response* scope_device_write(Request* req) {
    if (req->IsGet()) return NULL;
    String authorization = req->header("Authorization");
    if (scoped_is_supervisor(authorization, g_jwt_secret)) return NULL;
    if (req->method != "PATCH") return scoped_forbidden();
    if (!req->path.StartsWith("/api/v1/cameras/")
        && !req->path.StartsWith("/api/v1/speakers/")) return scoped_forbidden();
    owned auto devices = new List<String>();
    if (!load_assigned_devices(authorization, devices)) return resp_500("session roster unavailable");
    String id = path_after(req->path, req->path.StartsWith("/api/v1/cameras/")
        ? "/api/v1/cameras" : "/api/v1/speakers");
    if (!device_assigned(devices, id, id)) return resp_not_found("device");
    return NULL;
}

Response* app_handle(Request* req) {
    if (req->path.StartsWith("/api/")) {
        String authorization = req->header("Authorization");
        if (!auth_bearer_valid(authorization, g_jwt_secret)) return unauthorized();
        Response* denied = scope_device_write(req);
        if (denied != NULL) return denied;
    }
    owned Response* response = route_dispatch(req);
    return scope_device_response(req, move response);
}

static String env_or(char* name, String fallback) {
    String value = getenv(name);
    if ((char*)value == NULL || ((char*)value)[0] == 0) return fallback;
    return value;
}

int main(int argc, char** argv) {
    int port = atoi(env_or("SAFEWATCH_DEVICES_PORT", env_or("PORT", "8081")));
    String db_path = env_or("SAFEWATCH_DEVICES_DB", "data/devices.db");
    g_jwt_secret = env_or("SAFEWATCH_JWT_SECRET", "");
    g_devices_sessions_url = env_or("SAFEWATCH_SESSIONS_URL", g_devices_sessions_url);
    g_devices_admissions_url = env_or("SAFEWATCH_ADMISSIONS_URL", g_devices_admissions_url);
    g_sip_server = env_or("SAFEWATCH_SIP_SERVER", g_sip_server);
    g_sip_verify_server = atoi(env_or("SAFEWATCH_SIP_VERIFY_SERVER", "0"));
    if (strlen((char*)g_jwt_secret) < 32) {
        fprintf(stderr, "SAFEWATCH_JWT_SECRET must contain at least 32 bytes\n");
        return 2;
    }

    for (int i = 1; i < argc; i++) {
        String arg = argv[i];
        if (arg.StartsWith("--port="))
            port = atoi(arg.Substr(7, (int)arg.Length() - 7));
        else if (arg.StartsWith("--db="))
            db_path = arg.Substr(5, (int)arg.Length() - 5);
        else {
            fprintf(stderr, "usage: safewatch-devices [--port=8081] [--db=data/devices.db]\n");
            return 2;
        }
    }

    if (port < 1 || port > 65535) {
        fprintf(stderr, "invalid port: %d\n", port);
        return 2;
    }
    if (db_path.Empty()) {
        fprintf(stderr, "database path cannot be empty\n");
        return 2;
    }
    if (db_path != ":memory:") {
        String parent = Path.DirName(db_path);
        if (!parent.Empty() && parent != "." && Dir.CreateAll(parent) != 0) {
            fprintf(stderr, "cannot create database directory: %s\n", parent);
            return 1;
        }
    }
    if (devices_boot(db_path) != 0) return 1;

    printf("SafeWatch devices API listening on http://127.0.0.1:%d\n", port);
    for (auto route in route_list())
        printf("  %-6s %s\n", route.method, route.path);
    fflush(stdout);
    return serve(port);
}
