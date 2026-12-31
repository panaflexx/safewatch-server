#include "store.h"
#include <stdio.h>

static String g_sessions_db_path = "";
static Sqlite* g_sessions_mem_db = null;
static _Thread_local Sqlite* t_sessions_db = null;
String g_sessions_jwt_secret = "";
String g_sessions_admissions_url = "http://127.0.0.1:8082";
int g_sessions_token_ttl = 3600;
int g_sessions_idle_timeout = 45;

Sqlite* sessions_db() {
    if (g_sessions_db_path == ":memory:") return g_sessions_mem_db;
    if (t_sessions_db == null) {
        t_sessions_db = Sqlite.OpenOrThrow(g_sessions_db_path);
        t_sessions_db.Execute("PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
    }
    return t_sessions_db;
}

int sessions_boot(String db_path) {
    try {
        g_sessions_db_path = db_path;
        Sqlite* db = Sqlite.Open(db_path);
        if (db == null || !db.IsOpen) {
            delete db;
            fprintf(stderr, "cannot open sessions database: %s\n", db_path);
            return 1;
        }
        if (db_path == ":memory:") g_sessions_mem_db = db;
        else t_sessions_db = db;
        db.Execute(
            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
        db.Execute(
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
        owned auto user_columns = sessions_db().Query("PRAGMA table_info(users)");
        bool has_supervisor = false;
        for (auto column in user_columns) {
            String name = (char*)column.name;
            if (name == "supervisor") has_supervisor = true;
        }
        if (!has_supervisor)
            sessions_db().Execute(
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
        dict check = sessions_db().QueryOne("SELECT 1 AS ok");
        if (check == 0) return resp_500("database unavailable");
        dict body = { "ok": true, "service": "safewatch-sessions" };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database unavailable");
    }
}
