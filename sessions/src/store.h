#ifndef SAFEWATCH_SESSIONS_STORE_H
#define SAFEWATCH_SESSIONS_STORE_H

#include "httpserve.h"
#include "sqlite.h"
#include "dict_types.h"
#include <string.h>

#define SESSION_UTC_NOW "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

extern Sqlite* g_sessions_db;
extern String g_sessions_jwt_secret;
extern String g_sessions_admissions_url;
extern int g_sessions_token_ttl;
extern int g_sessions_idle_timeout;

int sessions_boot(String db_path);
int sessions_seed_users(String users_json);
Response* session_payload(String session_id);

static int session_is_string(dict value) {
    return value != 0 && value.Type() == DICT_STRING;
}

static int session_nonempty_string(dict value) {
    if (!session_is_string(value)) return 0;
    String text = (char*)value;
    return !text.Trim().Empty();
}

static String session_string_or(dict value, String fallback) {
    return session_is_string(value) ? (char*)value : fallback;
}

static String session_database_now() {
    dict row = g_sessions_db.QueryOne("SELECT " SESSION_UTC_NOW " AS now");
    return (char*)row.now;
}

static Response* session_no_content() {
    return new Response(204, "No Content", "");
}

#endif
