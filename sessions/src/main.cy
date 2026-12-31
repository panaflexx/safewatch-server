#include "store.h"
#include "file.h"
#include <stdio.h>
#include <stdlib.h>

extern int auth_bearer_valid(String authorization, String secret);

static Response* unauthorized() {
    return new Response(401, "Unauthorized", "{\"error\":\"valid bearer token required\"}");
}

Response* app_handle(Request* req) {
    try {
        if (req.path == "/api/v1/auth/login") return route_dispatch(req);
        if (req.path.StartsWith("/api/")
            && !auth_bearer_valid(req.header("Authorization"), g_sessions_jwt_secret))
            return unauthorized();
        return route_dispatch(req);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

static String env_or(String name, String fallback) {
    String value = getenv(name);
    return (value == null || value.Empty()) ? fallback : value;
}

int main(int argc, char** argv) {
    int port = atoi(env_or("SAFEWATCH_SESSIONS_PORT", env_or("PORT", "8083")));
    int workers = atoi(env_or("SAFEWATCH_WORKERS", "4"));
    String db_path = env_or("SAFEWATCH_SESSIONS_DB", "data/sessions.db");
    g_sessions_jwt_secret = env_or("SAFEWATCH_JWT_SECRET", "");
    g_sessions_admissions_url = env_or("SAFEWATCH_ADMISSIONS_URL", g_sessions_admissions_url);
    g_sessions_token_ttl = atoi(env_or("SAFEWATCH_JWT_TTL", "3600"));
    g_sessions_idle_timeout = atoi(env_or("SAFEWATCH_SESSION_IDLE_TIMEOUT", "45"));
    String local_users = env_or("SAFEWATCH_LOCAL_USERS", "");
    String local_users_file = env_or("SAFEWATCH_LOCAL_USERS_FILE", "sessions/local-users.json");
    if (local_users.Empty() && File.IsFile(local_users_file))
        local_users = File.ReadText(local_users_file);
    if (strlen(g_sessions_jwt_secret) < 32) {
        fprintf(stderr, "SAFEWATCH_JWT_SECRET must contain at least 32 bytes\n");
        return 2;
    }
    if (g_sessions_token_ttl < 300 || g_sessions_token_ttl > 86400) {
        fprintf(stderr, "SAFEWATCH_JWT_TTL must be between 300 and 86400 seconds\n");
        return 2;
    }
    if (g_sessions_idle_timeout < 15 || g_sessions_idle_timeout > 300) {
        fprintf(stderr, "SAFEWATCH_SESSION_IDLE_TIMEOUT must be between 15 and 300 seconds\n");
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
            fprintf(stderr, "usage: safewatch-sessions [--port=8083] [--db=data/sessions.db] [--workers=4]\n");
            return 2;
        }
    }
    if (port < 1 || port > 65535 || db_path.Empty()) {
        fprintf(stderr, "invalid port or database path\n");
        return 2;
    }
    while (g_sessions_admissions_url.EndsWith("/"))
        g_sessions_admissions_url = g_sessions_admissions_url.Substr(
            0, (int)g_sessions_admissions_url.Length() - 1);
    if (g_sessions_admissions_url.Empty()) {
        fprintf(stderr, "admissions URL cannot be empty\n");
        return 2;
    }
    if (db_path != ":memory:") {
        String parent = Path.DirName(db_path);
        if (!parent.Empty() && parent != "." && Dir.CreateAll(parent) != 0) {
            fprintf(stderr, "cannot create database directory: %s\n", parent);
            return 1;
        }
    }
    if (sessions_boot(db_path) != 0) return 1;
    if (sessions_seed_users(local_users) != 0) return 1;

    if (db_path == ":memory:") workers = 1;
    if (workers < 1) workers = 1;
    if (workers > 32) workers = 32;
    route_init();
    printf("SafeWatch session API listening on http://127.0.0.1:%d (%d workers)\n", port, workers);
    for (auto route in route_list())
        printf("  %-6s %s\n", route.method, route.path);
    fflush(stdout);
    return serve_workers(port, workers);
}
