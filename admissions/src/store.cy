#include "store.h"
#include <stdio.h>

#define UTC_NOW "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

static String g_admissions_db_path = "";
static Sqlite* g_admissions_mem_db = null;
static _Thread_local Sqlite* t_admissions_db = null;

Sqlite* admissions_db() {
    if (g_admissions_db_path == ":memory:") return g_admissions_mem_db;
    if (t_admissions_db == null) {
        t_admissions_db = Sqlite.OpenOrThrow(g_admissions_db_path);
        t_admissions_db.Execute("PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
    }
    return t_admissions_db;
}

int admissions_boot(String db_path) {
    try {
        g_admissions_db_path = db_path;
        Sqlite* db = Sqlite.Open(db_path);
        if (db == null || !db.IsOpen) {
            delete db;
            fprintf(stderr, "cannot open admissions database: %s\n", db_path);
            return 1;
        }
        if (db_path == ":memory:") g_admissions_mem_db = db;
        else t_admissions_db = db;
        db.Execute(
            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
        db.Execute(
            "CREATE TABLE IF NOT EXISTS patients ("
            " id VARCHAR(16) PRIMARY KEY DEFAULT (lower(hex(randomblob(8)))),"
            " First VARCHAR(64) NOT NULL,"
            " Last VARCHAR(64) NOT NULL,"
            " DOB TEXT NOT NULL,"
            " externalPtId TEXT UNIQUE,"
            " sex VARCHAR(32) NOT NULL);"
            "CREATE TABLE IF NOT EXISTS admissions ("
            " id VARCHAR(16) PRIMARY KEY DEFAULT (lower(hex(randomblob(8)))),"
            " patientId VARCHAR(16) NOT NULL REFERENCES patients(id) ON DELETE RESTRICT,"
            " CSN TEXT NOT NULL,"
            " Location VARCHAR(64) NOT NULL,"
            " DeviceId VARCHAR(16),"
            " Note VARCHAR(1024),"
            " AddDateTime TEXT NOT NULL DEFAULT (" UTC_NOW "),"
            " CreateDateTime TEXT NOT NULL DEFAULT (" UTC_NOW "),"
            " RemoveDateTime TEXT,"
            " Active INTEGER NOT NULL DEFAULT 1 CHECK(Active IN(0,1)));"
            "CREATE TABLE IF NOT EXISTS contacts ("
            " id VARCHAR(16) PRIMARY KEY DEFAULT (lower(hex(randomblob(8)))),"
            " AddId VARCHAR(16) NOT NULL REFERENCES admissions(id) ON DELETE RESTRICT,"
            " First VARCHAR(64) NOT NULL,"
            " Last VARCHAR(64) NOT NULL,"
            " Phone VARCHAR(32) NOT NULL,"
            " Role VARCHAR(64) NOT NULL,"
            " CreateDate TEXT NOT NULL DEFAULT (" UTC_NOW "),"
            " LastNotification TEXT,"
            " ExpirationDateTime TEXT);"
            "CREATE INDEX IF NOT EXISTS admissions_patient_idx ON admissions(patientId);"
            "CREATE INDEX IF NOT EXISTS admissions_device_idx ON admissions(DeviceId);"
            "CREATE INDEX IF NOT EXISTS contacts_admission_idx ON contacts(AddId);");
        return 0;
    } catch (SqliteError e) {
        fprintf(stderr, "admissions database initialization failed: %s\n", e.Message);
        return 1;
    }
}

[[HttpGet("/health")]]
static Response* admissions_health(Request* req) {
    (void)req;
    try {
        dict check = admissions_db().QueryOne("SELECT 1 AS ok");
        if (check == 0) return resp_500("database unavailable");
        dict body = { "ok": true, "service": "safewatch-admissions" };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database unavailable");
    }
}
