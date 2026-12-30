#include "store.h"

#define ADMISSION_UTC_NOW "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

static String admission_validation_error(dict body, int creating) {
    if (creating && (!sw_nonempty_string(body.patientId)
        || !sw_nonempty_string(body.CSN) || !sw_nonempty_string(body.Location)))
        return "patientId, CSN, and Location are required";
    if (body.id != 0) {
        if (!sw_nonempty_string(body.id)) return "id must be a non-empty string";
        String id = (char*)body.id;
        if (!sw_id_ok(id.Trim())) return "id must contain 1 to 16 characters";
    }
    if (body.patientId != 0) {
        if (!sw_nonempty_string(body.patientId)) return "patientId must be a non-empty string";
        String patient = (char*)body.patientId;
        if (!sw_id_ok(patient.Trim())) return "patientId must contain 1 to 16 characters";
    }
    if (body.CSN != 0 && !sw_nonempty_string(body.CSN)) return "CSN must be a non-empty string";
    if (body.Location != 0) {
        if (!sw_nonempty_string(body.Location)) return "Location must be a non-empty string";
        String location = (char*)body.Location;
        if (!sw_length_ok(location.Trim(), 64)) return "Location must contain 1 to 64 characters";
    }
    if (body.DeviceId.Type() != DICT_NULL) {
        if (!sw_nonempty_string(body.DeviceId)) return "DeviceId must be a non-empty string";
        String device = (char*)body.DeviceId;
        if (!sw_id_ok(device.Trim())) return "DeviceId must contain 1 to 16 characters";
    }
    if (body.Note.Type() != DICT_NULL) {
        if (!sw_is_string(body.Note)) return "Note must be a string";
        String note = (char*)body.Note;
        if (note.Length() > 1024) return "Note must contain at most 1024 characters";
    }
    if (body.AddDateTime != 0) {
        if (!sw_nonempty_string(body.AddDateTime)) return "AddDateTime must be a non-empty string";
        String value = (char*)body.AddDateTime;
        if (!sw_datetime_ok(value.Trim())) return "AddDateTime must be an ISO date/time";
    }
    if (body.CreateDateTime != 0) {
        if (!sw_nonempty_string(body.CreateDateTime)) return "CreateDateTime must be a non-empty string";
        String value = (char*)body.CreateDateTime;
        if (!sw_datetime_ok(value.Trim())) return "CreateDateTime must be an ISO date/time";
    }
    if (body.RemoveDateTime.Type() != DICT_NULL) {
        if (!sw_nonempty_string(body.RemoveDateTime)) return "RemoveDateTime must be a non-empty string";
        String value = (char*)body.RemoveDateTime;
        if (!sw_datetime_ok(value.Trim())) return "RemoveDateTime must be an ISO date/time";
    }
    if (body.Active != 0 && body.Active.Type() != DICT_BOOL)
        return "Active must be a Boolean";
    return NULL;
}

static int patient_exists(String id) {
    owned auto rows = g_admissions_db.Query(
        "SELECT id FROM patients WHERE id=?", "s", (char*)id);
    return rows.Count() != 0;
}

static dict admission_json(dict row) {
    bool active = (int)row.Active != 0;
    row.Active = active;
    return row;
}

static Response* admission_row(String id) {
    owned auto rows = g_admissions_db.Query("SELECT * FROM admissions WHERE id=?", "s", (char*)id);
    if (rows.Count() == 0) return resp_not_found("admission");
    return resp_ok(admission_json(rows.Get(0)).Json());
}

static String database_now() {
    dict row = g_admissions_db.QueryOne("SELECT " ADMISSION_UTC_NOW " AS now");
    return (char*)row.now;
}

[[HttpGet("/api/v1/admissions")]]
static Response* admissions_list(Request* req) {
    int limit = req->argInt("limit");
    int offset = req->argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String patient = req->arg("patientId");
    String device = req->arg("DeviceId");
    if ((char*)patient == NULL) patient = "";
    if ((char*)device == NULL) device = "";
    int active = -1;
    String active_text = req->arg("Active");
    if ((char*)active_text != NULL && !active_text.Empty()) {
        if (active_text == "true" || active_text == "1") active = 1;
        else if (active_text == "false" || active_text == "0") active = 0;
        else return resp_bad_request("Active must be true or false");
    }
    try {
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM admissions WHERE (?='' OR patientId=?)"
            " AND (?='' OR DeviceId=?) AND (?<0 OR Active=?)"
            " ORDER BY CreateDateTime DESC,id LIMIT ? OFFSET ?",
            "ssssiiii", (char*)patient, (char*)patient, (char*)device, (char*)device,
            active, active, limit, offset);
        for (int i = 0; i < rows.Count(); i++) admission_json(rows.Get(i));
        dict count = g_admissions_db.QueryOne(
            "SELECT COUNT(*) AS count FROM admissions WHERE (?='' OR patientId=?)"
            " AND (?='' OR DeviceId=?) AND (?<0 OR Active=?)",
            "ssssii", (char*)patient, (char*)patient, (char*)device, (char*)device,
            active, active);
        dict body = { "total": (int)count.count, "admissions": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/admissions/summary")]]
static Response* admissions_summary(Request* req) {
    (void)req;
    try {
        dict counts = g_admissions_db.QueryOne(
            "SELECT COUNT(*) AS total,"
            " COALESCE(SUM(CASE WHEN Active=1 THEN 1 ELSE 0 END),0) AS active,"
            " COALESCE(SUM(CASE WHEN Active=0 THEN 1 ELSE 0 END),0) AS removed"
            " FROM admissions");
        dict body = {
            "total": (int)counts.total,
            "active": (int)counts.active,
            "removed": (int)counts.removed
        };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/admissions/{id}")]]
static Response* admissions_get(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid admission id required");
    try {
        return admission_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/admissions")]]
static Response* admissions_create(Request* req) {
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = admission_validation_error(req->body, 1);
    if ((char*)validation != NULL) return resp_bad_request(validation);
    String id = sw_string_or(req->body.id, NULL);
    String patient = ((String)(char*)req->body.patientId).Trim();
    String csn = ((String)(char*)req->body.CSN).Trim();
    String location = ((String)(char*)req->body.Location).Trim();
    String device = sw_string_or(req->body.DeviceId, NULL);
    String note = sw_string_or(req->body.Note, NULL);
    String added = sw_string_or(req->body.AddDateTime, NULL);
    String created = sw_string_or(req->body.CreateDateTime, NULL);
    String removed = sw_string_or(req->body.RemoveDateTime, NULL);
    if ((char*)id != NULL) id = id.Trim();
    if ((char*)device != NULL) device = device.Trim();
    if ((char*)added != NULL) added = added.Trim();
    if ((char*)created != NULL) created = created.Trim();
    if ((char*)removed != NULL) removed = removed.Trim();
    bool active = req->body.Active != 0 ? (int)req->body.Active != 0 : true;
    try {
        if (!patient_exists(patient)) return resp_bad_request("patientId does not exist");
        if ((char*)id != NULL) {
            owned auto duplicate = g_admissions_db.Query(
                "SELECT id FROM admissions WHERE id=?", "s", (char*)id);
            if (duplicate.Count() != 0) return resp_conflict("admission id already exists");
        }
        g_admissions_db.Execute(
            "INSERT INTO admissions(id,patientId,CSN,Location,DeviceId,Note,"
            "AddDateTime,CreateDateTime,RemoveDateTime,Active) VALUES("
            "COALESCE(?,lower(hex(randomblob(8)))),?,?,?,?,?,"
            "COALESCE(?," ADMISSION_UTC_NOW "),COALESCE(?," ADMISSION_UTC_NOW "),?,?)",
            "sssssssssi", (char*)id, (char*)patient, (char*)csn, (char*)location,
            (char*)device, (char*)note, (char*)added, (char*)created, (char*)removed, active);
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM admissions WHERE rowid=?", "l", g_admissions_db.LastInsertRowId());
        return resp_created(admission_json(rows.Get(0)).Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/admissions/{id}")]]
static Response* admissions_update(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid admission id required");
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = admission_validation_error(req->body, 0);
    if ((char*)validation != NULL) return resp_bad_request(validation);
    try {
        owned auto current_rows = g_admissions_db.Query(
            "SELECT * FROM admissions WHERE id=?", "s", (char*)id);
        if (current_rows.Count() == 0) return resp_not_found("admission");
        dict current = current_rows.Get(0);
        String patient = sw_string_or(req->body.patientId, (char*)current.patientId).Trim();
        String csn = sw_string_or(req->body.CSN, (char*)current.CSN).Trim();
        String location = sw_string_or(req->body.Location, (char*)current.Location).Trim();
        String device = (char*)current.DeviceId;
        String note = (char*)current.Note;
        if ("DeviceId" in req->body) device = sw_string_or(req->body.DeviceId, NULL);
        if ("Note" in req->body) note = sw_string_or(req->body.Note, NULL);
        if ((char*)device != NULL) device = device.Trim();
        String added = sw_string_or(req->body.AddDateTime, (char*)current.AddDateTime).Trim();
        String created = sw_string_or(req->body.CreateDateTime, (char*)current.CreateDateTime).Trim();
        String removed = (char*)current.RemoveDateTime;
        bool active = (int)current.Active != 0;
        if ("RemoveDateTime" in req->body) removed = sw_string_or(req->body.RemoveDateTime, NULL);
        if ("Active" in req->body) {
            active = (int)req->body.Active != 0;
            if (active) removed = NULL;
            else if ((char*)removed == NULL) removed = database_now();
        }
        if ((char*)removed != NULL) removed = removed.Trim();
        if (!patient_exists(patient)) return resp_bad_request("patientId does not exist");
        g_admissions_db.Execute(
            "UPDATE admissions SET patientId=?,CSN=?,Location=?,DeviceId=?,Note=?,"
            "AddDateTime=?,CreateDateTime=?,RemoveDateTime=?,Active=? WHERE id=?",
            "ssssssssis", (char*)patient, (char*)csn, (char*)location, (char*)device,
            (char*)note, (char*)added, (char*)created, (char*)removed, active, (char*)id);
        return admission_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/admissions/{id}")]]
static Response* admissions_remove(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid admission id required");
    try {
        int changed = g_admissions_db.Execute(
            "UPDATE admissions SET Active=0,RemoveDateTime=" ADMISSION_UTC_NOW " WHERE id=?",
            "s", (char*)id);
        if (changed == 0) return resp_not_found("admission");
        return admission_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
