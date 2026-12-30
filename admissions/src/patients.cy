#include "store.h"

static String patient_validation_error(dict body, int creating) {
    if (creating && (!sw_nonempty_string(body.First) || !sw_nonempty_string(body.Last)
        || !sw_nonempty_string(body.DOB) || !sw_nonempty_string(body.sex)))
        return "First, Last, DOB, and sex are required";
    if (body.id != 0) {
        if (!sw_nonempty_string(body.id)) return "id must be a non-empty string";
        String id = (char*)body.id;
        if (!sw_id_ok(id.Trim())) return "id must contain 1 to 16 characters";
    }
    if (body.First != 0) {
        if (!sw_nonempty_string(body.First)) return "First must be a non-empty string";
        String first = (char*)body.First;
        if (!sw_length_ok(first.Trim(), 64)) return "First must contain 1 to 64 characters";
    }
    if (body.Last != 0) {
        if (!sw_nonempty_string(body.Last)) return "Last must be a non-empty string";
        String last = (char*)body.Last;
        if (!sw_length_ok(last.Trim(), 64)) return "Last must contain 1 to 64 characters";
    }
    if (body.DOB != 0) {
        if (!sw_nonempty_string(body.DOB)) return "DOB must be a non-empty string";
        String dob = (char*)body.DOB;
        if (!sw_date_ok(dob.Trim())) return "DOB must use YYYY-MM-DD";
    }
    if (body.sex != 0) {
        if (!sw_nonempty_string(body.sex)) return "sex must be a non-empty string";
        String sex = (char*)body.sex;
        if (!sw_length_ok(sex.Trim(), 32)) return "sex must contain 1 to 32 characters";
    }
    if (body.externalPtId.Type() != DICT_NULL) {
        if (!sw_nonempty_string(body.externalPtId)) return "externalPtId must be a non-empty string";
        String external = (char*)body.externalPtId;
        if (!sw_length_ok(external.Trim(), 128)) return "externalPtId is too long";
    }
    return NULL;
}

static Response* patient_row(String id) {
    owned auto rows = g_admissions_db.Query("SELECT * FROM patients WHERE id=?", "s", (char*)id);
    if (rows.Count() == 0) return resp_not_found("patient");
    return resp_ok(rows.Get(0).Json());
}

[[HttpGet("/api/v1/patients")]]
static Response* patients_list(Request* req) {
    int limit = req->argInt("limit");
    int offset = req->argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String external = req->arg("externalPtId");
    if ((char*)external == NULL) external = "";
    try {
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM patients WHERE (?='' OR externalPtId=?)"
            " ORDER BY Last,First,id LIMIT ? OFFSET ?",
            "ssii", (char*)external, (char*)external, limit, offset);
        dict count = g_admissions_db.QueryOne(
            "SELECT COUNT(*) AS count FROM patients WHERE (?='' OR externalPtId=?)",
            "ss", (char*)external, (char*)external);
        dict body = { "total": (int)count.count, "patients": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/patients/{id}")]]
static Response* patients_get(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid patient id required");
    try {
        return patient_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/patients")]]
static Response* patients_create(Request* req) {
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = patient_validation_error(req->body, 1);
    if ((char*)validation != NULL) return resp_bad_request(validation);
    String id = sw_string_or(req->body.id, NULL);
    if ((char*)id != NULL) id = id.Trim();
    String first = ((String)(char*)req->body.First).Trim();
    String last = ((String)(char*)req->body.Last).Trim();
    String dob = ((String)(char*)req->body.DOB).Trim();
    String external = sw_string_or(req->body.externalPtId, NULL);
    if ((char*)external != NULL) external = external.Trim();
    String sex = ((String)(char*)req->body.sex).Trim();
    try {
        if ((char*)id != NULL) {
            owned auto duplicate = g_admissions_db.Query(
                "SELECT id FROM patients WHERE id=?", "s", (char*)id);
            if (duplicate.Count() != 0) return resp_conflict("patient id already exists");
        }
        if ((char*)external != NULL) {
            owned auto duplicate = g_admissions_db.Query(
                "SELECT id FROM patients WHERE externalPtId=?", "s", (char*)external);
            if (duplicate.Count() != 0) return resp_conflict("externalPtId already exists");
        }
        g_admissions_db.Execute(
            "INSERT INTO patients(id,First,Last,DOB,externalPtId,sex)"
            " VALUES(COALESCE(?,lower(hex(randomblob(8)))),?,?,?,?,?)",
            "ssssss", (char*)id, (char*)first, (char*)last,
            (char*)dob, (char*)external, (char*)sex);
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM patients WHERE rowid=?", "l", g_admissions_db.LastInsertRowId());
        return resp_created(rows.Get(0).Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/patients/{id}")]]
static Response* patients_update(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid patient id required");
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = patient_validation_error(req->body, 0);
    if ((char*)validation != NULL) return resp_bad_request(validation);
    try {
        owned auto current_rows = g_admissions_db.Query(
            "SELECT * FROM patients WHERE id=?", "s", (char*)id);
        if (current_rows.Count() == 0) return resp_not_found("patient");
        dict current = current_rows.Get(0);
        String first = sw_string_or(req->body.First, (char*)current.First).Trim();
        String last = sw_string_or(req->body.Last, (char*)current.Last).Trim();
        String dob = sw_string_or(req->body.DOB, (char*)current.DOB).Trim();
        String sex = sw_string_or(req->body.sex, (char*)current.sex).Trim();
        String external = (char*)current.externalPtId;
        if ("externalPtId" in req->body) external = sw_string_or(req->body.externalPtId, NULL);
        if ((char*)external != NULL) external = external.Trim();
        if ((char*)external != NULL) {
            owned auto duplicate = g_admissions_db.Query(
                "SELECT id FROM patients WHERE externalPtId=? AND id<>?",
                "ss", (char*)external, (char*)id);
            if (duplicate.Count() != 0) return resp_conflict("externalPtId already exists");
        }
        g_admissions_db.Execute(
            "UPDATE patients SET First=?,Last=?,DOB=?,externalPtId=?,sex=? WHERE id=?",
            "ssssss", (char*)first, (char*)last, (char*)dob,
            (char*)external, (char*)sex, (char*)id);
        return patient_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/patients/{id}")]]
static Response* patients_delete(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid patient id required");
    try {
        owned auto admissions = g_admissions_db.Query(
            "SELECT id FROM admissions WHERE patientId=? LIMIT 1", "s", (char*)id);
        if (admissions.Count() != 0)
            return resp_conflict("patient has admissions");
        if (g_admissions_db.Execute("DELETE FROM patients WHERE id=?", "s", (char*)id) == 0)
            return resp_not_found("patient");
        return sw_no_content();
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
