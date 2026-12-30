#include "store.h"
#include <stdio.h>

Sqlite* g_sessions_db = NULL;
String g_sessions_jwt_secret = "";
String g_sessions_admissions_url = "http://127.0.0.1:8082";
int g_sessions_token_ttl = 3600;
int g_sessions_idle_timeout = 45;

int sessions_boot(String db_path) {
    try {
        g_sessions_db = Sqlite.Open(db_path);
        if (g_sessions_db == NULL || !g_sessions_db.IsOpen) {
            fprintf(stderr, "cannot open sessions database: %s\n", db_path);
            return 1;
        }
        g_sessions_db.Execute(
            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
        g_sessions_db.Execute(
            "CREATE TABLE IF NOT EXISTS users ("
            " username VARCHAR(64) PRIMARY KEY,"
            " displayName VARCHAR(128) NOT NULL,"
            " passwordHash TEXT NOT NULL,"
            " supervisor INTEGER NOT NULL DEFAULT 0 CHECK(supervisor IN(0,1)),"
            " Active INTEGER NOT NULL DEFAULT 1 CHECK(Active IN(0,1)),"
            " createdAt TEXT NOT NULL DEFAULT (" SESSION_UTC_NOW "),"
            " lastLoginAt TEXT);"
            "CREATE TABLE IF NOT EXISTS sessions ("
            " id VARCHAR(16) PRIMARY KEY,"
            " username VARCHAR(64) NOT NULL REFERENCES users(username) ON DELETE CASCADE,"
            " status VARCHAR(16) NOT NULL CHECK(status IN('active','break','logged_out')),"
            " loginAt TEXT NOT NULL DEFAULT (" SESSION_UTC_NOW "),"
            " lastActivityAt TEXT NOT NULL DEFAULT (" SESSION_UTC_NOW "),"
            " breakAt TEXT,"
            " logoutAt TEXT,"
            " expiresAt INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS ownership ("
            " patientId VARCHAR(16) PRIMARY KEY,"
            " username VARCHAR(64) NOT NULL REFERENCES users(username) ON DELETE CASCADE,"
            " createdAt TEXT NOT NULL DEFAULT (" SESSION_UTC_NOW "),"
            " updatedAt TEXT NOT NULL DEFAULT (" SESSION_UTC_NOW "));"
            "CREATE TABLE IF NOT EXISTS assignments ("
            " patientId VARCHAR(16) PRIMARY KEY,"
            " username VARCHAR(64) REFERENCES users(username) ON DELETE CASCADE,"
            " assignedAt TEXT NOT NULL DEFAULT (" SESSION_UTC_NOW "));"
            "CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(username,status);"
            "CREATE INDEX IF NOT EXISTS ownership_user_idx ON ownership(username);"
            "CREATE INDEX IF NOT EXISTS assignments_user_idx ON assignments(username);");
        owned auto user_columns = g_sessions_db.Query("PRAGMA table_info(users)");
        int has_supervisor = 0;
        for (auto column in user_columns) {
            String name = (char*)column.name;
            if (name == "supervisor") has_supervisor = 1;
        }
        if (!has_supervisor)
            g_sessions_db.Execute(
                "ALTER TABLE users ADD COLUMN supervisor INTEGER NOT NULL DEFAULT 0");
        return 0;
    } catch (SqliteError e) {
        fprintf(stderr, "sessions database initialization failed: %s\n", e.Message);
        return 1;
    }
}

[[HttpGet("/health")]]
static Response* sessions_health(Request* req) {
    (void)req;
    try {
        dict check = g_sessions_db.QueryOne("SELECT 1 AS ok");
        if (check == 0) return resp_500("database unavailable");
        dict body = { "ok": true, "service": "safewatch-sessions" };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database unavailable");
    }
}
