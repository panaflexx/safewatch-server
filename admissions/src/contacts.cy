#include "store.h"

#define CONTACT_UTC_NOW "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

static String contact_validation_error(dict body, int creating) {
    if (creating && (!sw_nonempty_string(body.AddId) || !sw_nonempty_string(body.First)
        || !sw_nonempty_string(body.Last) || !sw_nonempty_string(body.Phone)
        || !sw_nonempty_string(body.Role)))
        return "AddId, First, Last, Phone, and Role are required";
    if (body.id != 0) {
        if (!sw_nonempty_string(body.id)) return "id must be a non-empty string";
        String id = (char*)body.id;
        if (!sw_id_ok(id.Trim())) return "id must contain 1 to 16 characters";
    }
    if (body.AddId != 0) {
        if (!sw_nonempty_string(body.AddId)) return "AddId must be a non-empty string";
        String admission = (char*)body.AddId;
        if (!sw_id_ok(admission.Trim())) return "AddId must contain 1 to 16 characters";
    }
    if (body.First != 0) {
        if (!sw_nonempty_string(body.First)) return "First must be a non-empty string";
        String value = (char*)body.First;
        if (!sw_length_ok(value.Trim(), 64)) return "First must contain 1 to 64 characters";
    }
    if (body.Last != 0) {
        if (!sw_nonempty_string(body.Last)) return "Last must be a non-empty string";
        String value = (char*)body.Last;
        if (!sw_length_ok(value.Trim(), 64)) return "Last must contain 1 to 64 characters";
    }
    if (body.Phone != 0) {
        if (!sw_nonempty_string(body.Phone)) return "Phone must be a non-empty string";
        String value = (char*)body.Phone;
        if (!sw_length_ok(value.Trim(), 32)) return "Phone must contain 1 to 32 characters";
    }
    if (body.Role != 0) {
        if (!sw_nonempty_string(body.Role)) return "Role must be a non-empty string";
        String value = (char*)body.Role;
        if (!sw_length_ok(value.Trim(), 64)) return "Role must contain 1 to 64 characters";
    }
    if (body.CreateDate != 0) {
        if (!sw_nonempty_string(body.CreateDate)) return "CreateDate must be a non-empty string";
        String value = (char*)body.CreateDate;
        if (!sw_datetime_ok(value.Trim())) return "CreateDate must be an ISO date/time";
    }
    if (body.LastNotification.Type() != DICT_NULL) {
        if (!sw_nonempty_string(body.LastNotification)) return "LastNotification must be a non-empty string";
        String value = (char*)body.LastNotification;
        if (!sw_datetime_ok(value.Trim())) return "LastNotification must be an ISO date/time";
    }
    if (body.ExpirationDateTime.Type() != DICT_NULL) {
        if (!sw_nonempty_string(body.ExpirationDateTime)) return "ExpirationDateTime must be a non-empty string";
        String value = (char*)body.ExpirationDateTime;
        if (!sw_datetime_ok(value.Trim())) return "ExpirationDateTime must be an ISO date/time";
    }
    return NULL;
}

static int contact_admission_exists(String id) {
    owned auto rows = g_admissions_db.Query(
        "SELECT id FROM admissions WHERE id=?", "s", (char*)id);
    return rows.Count() != 0;
}

static Response* contact_row(String id) {
    owned auto rows = g_admissions_db.Query("SELECT * FROM contacts WHERE id=?", "s", (char*)id);
    if (rows.Count() == 0) return resp_not_found("contact");
    return resp_ok(rows.Get(0).Json());
}

[[HttpGet("/api/v1/contacts")]]
static Response* contacts_list(Request* req) {
    int limit = req->argInt("limit");
    int offset = req->argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String admission = req->arg("AddId");
    String role = req->arg("Role");
    if ((char*)admission == NULL) admission = "";
    if ((char*)role == NULL) role = "";
    try {
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM contacts WHERE (?='' OR AddId=?) AND (?='' OR Role=?)"
            " ORDER BY Last,First,id LIMIT ? OFFSET ?",
            "ssssii", (char*)admission, (char*)admission, (char*)role, (char*)role,
            limit, offset);
        dict count = g_admissions_db.QueryOne(
            "SELECT COUNT(*) AS count FROM contacts WHERE (?='' OR AddId=?) AND (?='' OR Role=?)",
            "ssss", (char*)admission, (char*)admission, (char*)role, (char*)role);
        dict body = { "total": (int)count.count, "contacts": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/admissions/{id}/contacts")]]
static Response* admission_contacts_list(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid admission id required");
    try {
        if (!contact_admission_exists(id)) return resp_not_found("admission");
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM contacts WHERE AddId=? ORDER BY Last,First,id", "s", (char*)id);
        dict body = { "total": rows.Count(), "contacts": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/contacts/{id}")]]
static Response* contacts_get(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid contact id required");
    try {
        return contact_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/contacts")]]
static Response* contacts_create(Request* req) {
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = contact_validation_error(req->body, 1);
    if ((char*)validation != NULL) return resp_bad_request(validation);
    String id = sw_string_or(req->body.id, NULL);
    String admission = ((String)(char*)req->body.AddId).Trim();
    String first = ((String)(char*)req->body.First).Trim();
    String last = ((String)(char*)req->body.Last).Trim();
    String phone = ((String)(char*)req->body.Phone).Trim();
    String role = ((String)(char*)req->body.Role).Trim();
    String created = sw_string_or(req->body.CreateDate, NULL);
    String notified = sw_string_or(req->body.LastNotification, NULL);
    String expiration = sw_string_or(req->body.ExpirationDateTime, NULL);
    if ((char*)id != NULL) id = id.Trim();
    if ((char*)created != NULL) created = created.Trim();
    if ((char*)notified != NULL) notified = notified.Trim();
    if ((char*)expiration != NULL) expiration = expiration.Trim();
    try {
        if (!contact_admission_exists(admission)) return resp_bad_request("AddId does not exist");
        if ((char*)id != NULL) {
            owned auto duplicate = g_admissions_db.Query(
                "SELECT id FROM contacts WHERE id=?", "s", (char*)id);
            if (duplicate.Count() != 0) return resp_conflict("contact id already exists");
        }
        g_admissions_db.Execute(
            "INSERT INTO contacts(id,AddId,First,Last,Phone,Role,CreateDate,"
            "LastNotification,ExpirationDateTime) VALUES("
            "COALESCE(?,lower(hex(randomblob(8)))),?,?,?,?,?,COALESCE(?," CONTACT_UTC_NOW "),?,?)",
            "sssssssss", (char*)id, (char*)admission, (char*)first, (char*)last,
            (char*)phone, (char*)role, (char*)created, (char*)notified, (char*)expiration);
        owned auto rows = g_admissions_db.Query(
            "SELECT * FROM contacts WHERE rowid=?", "l", g_admissions_db.LastInsertRowId());
        return resp_created(rows.Get(0).Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/contacts/{id}")]]
static Response* contacts_update(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid contact id required");
    if (req->body == 0 || req->body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = contact_validation_error(req->body, 0);
    if ((char*)validation != NULL) return resp_bad_request(validation);
    try {
        owned auto current_rows = g_admissions_db.Query(
            "SELECT * FROM contacts WHERE id=?", "s", (char*)id);
        if (current_rows.Count() == 0) return resp_not_found("contact");
        dict current = current_rows.Get(0);
        String admission = sw_string_or(req->body.AddId, (char*)current.AddId).Trim();
        String first = sw_string_or(req->body.First, (char*)current.First).Trim();
        String last = sw_string_or(req->body.Last, (char*)current.Last).Trim();
        String phone = sw_string_or(req->body.Phone, (char*)current.Phone).Trim();
        String role = sw_string_or(req->body.Role, (char*)current.Role).Trim();
        String created = sw_string_or(req->body.CreateDate, (char*)current.CreateDate).Trim();
        String notified = (char*)current.LastNotification;
        String expiration = (char*)current.ExpirationDateTime;
        if ("LastNotification" in req->body)
            notified = sw_string_or(req->body.LastNotification, NULL);
        if ("ExpirationDateTime" in req->body)
            expiration = sw_string_or(req->body.ExpirationDateTime, NULL);
        if ((char*)notified != NULL) notified = notified.Trim();
        if ((char*)expiration != NULL) expiration = expiration.Trim();
        if (!contact_admission_exists(admission)) return resp_bad_request("AddId does not exist");
        g_admissions_db.Execute(
            "UPDATE contacts SET AddId=?,First=?,Last=?,Phone=?,Role=?,CreateDate=?,"
            "LastNotification=?,ExpirationDateTime=? WHERE id=?",
            "sssssssss", (char*)admission, (char*)first, (char*)last, (char*)phone,
            (char*)role, (char*)created, (char*)notified, (char*)expiration, (char*)id);
        return contact_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/contacts/{id}")]]
static Response* contacts_delete(Request* req) {
    String id = req->arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid contact id required");
    try {
        if (g_admissions_db.Execute("DELETE FROM contacts WHERE id=?", "s", (char*)id) == 0)
            return resp_not_found("contact");
        return sw_no_content();
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
