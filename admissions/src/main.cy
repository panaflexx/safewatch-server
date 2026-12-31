#include "store.h"
#include "file.h"
#include <stdio.h>
#include <stdlib.h>

extern int auth_bearer_valid(String authorization, String secret);

String g_admissions_jwt_secret = "";
String g_admissions_sessions_url = "http://127.0.0.1:8083";

static Response* unauthorized() {
    return new Response(401, "Unauthorized", "{\"error\":\"valid bearer token required\"}");
}

static bool patient_in_assignments(dict assignments, String patient_id) {
    for (dict assignment in assignments) {
        String admission_id = (char*)assignment.patientId;
        if (admission_id == null) continue;
        dict admission = admissions_db().QueryOne(
            "SELECT patientId FROM admissions WHERE id=?", "s", admission_id);
        if (admission == 0) continue;
        String assigned_patient = (char*)admission.patientId;
        if (assigned_patient != null && assigned_patient == patient_id) return true;
    }
    return false;
}

static void filter_collection(dict body, const char* key, dict assignments, int kind) {
    dict source = body[key];
    if (source == 0 || source.Type() != DICT_ARRAY) return;
    auto visible = List<dict>();
    for (dict item in source) {
        String id = kind == 2 ? (char*)item.AddId : (char*)item.id;
        if (id == null) continue;
        if (kind == 1) {
            if (patient_in_assignments(assignments, id)) visible.Add(item);
        } else if (scoped_has_admission(assignments, id)) {
            visible.Add(item);
        }
    }
    body[key] = visible.ToDict();
    body.total = visible.Count();
}

static Response* scope_read_response(Request* req, owned Response* input) {
    owned Response* response = move input;
    if (!req.path.StartsWith("/api/") || response.status != 200) return move response;
    String authorization = req.header("Authorization");
    if (scoped_is_supervisor(authorization, g_admissions_jwt_secret)) return move response;
    dict assignments = scoped_assignments(authorization, g_admissions_sessions_url);
    if (assignments == 0) return resp_500("session roster unavailable");
    if (req.path == "/api/v1/admissions/summary") return scoped_forbidden();

    dict body = json(response.body);
    if (body == 0 || body.Type() != DICT_OBJECT) return move response;
    if (req.path == "/api/v1/admissions") {
        filter_collection(body, "admissions", assignments, 0);
    } else if (req.path == "/api/v1/patients") {
        filter_collection(body, "patients", assignments, 1);
    } else if (req.path == "/api/v1/contacts") {
        filter_collection(body, "contacts", assignments, 2);
    } else if (req.path.StartsWith("/api/v1/admissions/")) {
        String id = req.arg("id");
        if (!scoped_has_admission(assignments, id)) return resp_not_found("admission");
        if (req.path.EndsWith("/contacts"))
            filter_collection(body, "contacts", assignments, 2);
    } else if (req.path.StartsWith("/api/v1/patients/")) {
        String id = req.arg("id");
        if (!patient_in_assignments(assignments, id)) return resp_not_found("patient");
    } else if (req.path.StartsWith("/api/v1/contacts/")) {
        String admission_id = (char*)body.AddId;
        if (!scoped_has_admission(assignments, admission_id)) return resp_not_found("contact");
    }
    response.body = body.Json();
    return move response;
}

static Response* scope_write_request(Request* req) {
    if (req.IsGet()) return null;
    String authorization = req.header("Authorization");
    if (scoped_is_supervisor(authorization, g_admissions_jwt_secret)) return null;
    if (req.method != "PATCH") return scoped_forbidden();
    dict assignments = scoped_assignments(authorization, g_admissions_sessions_url);
    if (assignments == 0) return resp_500("session roster unavailable");

    if (req.path.StartsWith("/api/v1/admissions/")) {
        String id = path_after(req.path, "/api/v1/admissions");
        if (!scoped_has_admission(assignments, id)) return resp_not_found("admission");
        return null;
    }
    if (req.path.StartsWith("/api/v1/patients/")) {
        String id = path_after(req.path, "/api/v1/patients");
        if (!patient_in_assignments(assignments, id)) return resp_not_found("patient");
        return null;
    }
    if (req.path.StartsWith("/api/v1/contacts/")) {
        String id = path_after(req.path, "/api/v1/contacts");
        dict contact = admissions_db().QueryOne(
            "SELECT AddId FROM contacts WHERE id=?", "s", id);
        if (contact == 0) return resp_not_found("contact");
        String admission_id = (char*)contact.AddId;
        if (!scoped_has_admission(assignments, admission_id)) return resp_not_found("contact");
        return null;
    }
    return scoped_forbidden();
}

Response* app_handle(Request* req) {
    try {
        if (req.path.StartsWith("/api/")) {
            String authorization = req.header("Authorization");
            if (!auth_bearer_valid(authorization, g_admissions_jwt_secret)) return unauthorized();
            Response* denied = scope_write_request(req);
            if (denied != null) return denied;
        }
        owned Response* response = route_dispatch(req);
        return scope_read_response(req, move response);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

static String env_or(String name, String fallback) {
    String value = getenv(name);
    return (value == null || value.Empty()) ? fallback : value;
}

int main(int argc, char** argv) {
    int port = atoi(env_or("SAFEWATCH_ADMISSIONS_PORT", env_or("PORT", "8082")));
    int workers = atoi(env_or("SAFEWATCH_WORKERS", "4"));
    String db_path = env_or("SAFEWATCH_ADMISSIONS_DB", "data/admissions.db");
    g_admissions_jwt_secret = env_or("SAFEWATCH_JWT_SECRET", "");
    g_admissions_sessions_url = env_or("SAFEWATCH_SESSIONS_URL", g_admissions_sessions_url);
    if (strlen(g_admissions_jwt_secret) < 32) {
        fprintf(stderr, "SAFEWATCH_JWT_SECRET must contain at least 32 bytes\n");
        return 2;
    }

    for (int i = 1; i < argc; i++) {
        String arg = argv[i];
        if (arg.StartsWith("--port="))
            port = atoi(arg.Substr(7, (int)arg.Length() - 7));
        else if (arg.StartsWith("--db="))
            db_path = arg.Substr(5, (int)arg.Length() - 5);
        else if (arg.StartsWith("--workers="))
            workers = atoi(arg.Substr(10, (int)arg.Length() - 10));
        else {
            fprintf(stderr, "usage: safewatch-admissions [--port=8082] [--db=data/admissions.db] [--workers=4]\n");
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
    if (admissions_boot(db_path) != 0) return 1;

    if (db_path == ":memory:") workers = 1;
    if (workers < 1) workers = 1;
    if (workers > 32) workers = 32;
    route_init();
    printf("SafeWatch admissions API listening on http://127.0.0.1:%d (%d workers)\n", port, workers);
    for (auto route in route_list())
        printf("  %-6s %s\n", route.method, route.path);
    fflush(stdout);
    return serve_workers(port, workers);
}
