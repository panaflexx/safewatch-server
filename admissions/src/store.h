#ifndef SAFEWATCH_ADMISSIONS_STORE_H
#define SAFEWATCH_ADMISSIONS_STORE_H

#include "httpserve.h"
#include "sqlite.h"
#include "dict_types.h"
#include "scoped_auth.h"
#include <string.h>

extern Sqlite* g_admissions_db;
extern String g_admissions_sessions_url;
int admissions_boot(String db_path);

static int sw_is_string(dict value) {
    return value != 0 && value.Type() == DICT_STRING;
}

static int sw_nonempty_string(dict value) {
    if (!sw_is_string(value)) return 0;
    String text = (char*)value;
    return !text.Trim().Empty();
}

static String sw_string_or(dict value, String fallback) {
    return sw_is_string(value) ? (char*)value : fallback;
}

static int sw_length_ok(String value, int maximum) {
    return (char*)value != NULL && !value.Empty() && value.Length() <= maximum;
}

static int sw_id_ok(String value) {
    return sw_length_ok(value, 16);
}

static int sw_date_ok(String value) {
    if ((char*)value == NULL || strlen((char*)value) != 10) return 0;
    char* text = (char*)value;
    for (int i = 0; i < 10; i++) {
        if (i == 4 || i == 7) {
            if (text[i] != '-') return 0;
        } else if (text[i] < '0' || text[i] > '9') return 0;
    }
    int month = (text[5] - '0') * 10 + text[6] - '0';
    int day = (text[8] - '0') * 10 + text[9] - '0';
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

static int sw_datetime_ok(String value) {
    if ((char*)value == NULL || value.Empty() || value.Length() > 64) return 0;
    String date = value.Substr(0, 10);
    if (!sw_date_ok(date)) return 0;
    if (value.Length() == 10) return 1;
    char* text = (char*)value;
    return text[10] == 'T' || text[10] == ' ';
}

static Response* sw_no_content() {
    return new Response(204, "No Content", "");
}

#endif
