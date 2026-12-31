#include "store.h"

#define CONTACT_UTC_NOW "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

static String contact_validation_error(dict body, bool creating) {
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
    return null;
}

static bool contact_admission_exists(String id) {
    return admissions_db().QueryOne("SELECT id FROM admissions WHERE id=?", "s", id) != 0;
}

static Response* contact_row(String id) {
    dict row = admissions_db().QueryOne("SELECT * FROM contacts WHERE id=?", "s", id);
    if (row == 0) return resp_not_found("contact");
    return resp_ok(row.Json());
}

[[HttpGet("/api/v1/contacts")]]
static Response* contacts_list(Request* req) {
    int limit = req.argInt("limit");
    int offset = req.argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String admission = req.arg("AddId") ?? "";
    String role = req.arg("Role") ?? "";
    try {
        owned auto rows = admissions_db().Query(
            "SELECT * FROM contacts WHERE (?='' OR AddId=?) AND (?='' OR Role=?)"
            " ORDER BY Last,First,id LIMIT ? OFFSET ?",
            "ssssii", admission, admission, role, role, limit, offset);
        dict count = admissions_db().QueryOne(
            "SELECT COUNT(*) AS count FROM contacts WHERE (?='' OR AddId=?) AND (?='' OR Role=?)",
            "ssss", admission, admission, role, role);
        dict body = { "total": (int)count.count, "contacts": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/admissions/{id}/contacts")]]
static Response* admission_contacts_list(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid admission id required");
    try {
        if (!contact_admission_exists(id)) return resp_not_found("admission");
        owned auto rows = admissions_db().Query(
            "SELECT * FROM contacts WHERE AddId=? ORDER BY Last,First,id", "s", id);
        dict body = { "total": rows.Count(), "contacts": rows.ToDict() };
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/contacts/{id}")]]
static Response* contacts_get(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid contact id required");
    try {
        return contact_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPost("/api/v1/contacts")]]
static Response* contacts_create(Request* req) {
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = contact_validation_error(req.body, true);
    if (validation != null) return resp_bad_request(validation);
    String id = sw_string_or(req.body.id, null);
    String admission = ((String)(char*)req.body.AddId).Trim();
    String first = ((String)(char*)req.body.First).Trim();
    String last = ((String)(char*)req.body.Last).Trim();
    String phone = ((String)(char*)req.body.Phone).Trim();
    String role = ((String)(char*)req.body.Role).Trim();
    String created = sw_string_or(req.body.CreateDate, null);
    String notified = sw_string_or(req.body.LastNotification, null);
    String expiration = sw_string_or(req.body.ExpirationDateTime, null);
    if (id != null) id = id.Trim();
    if (created != null) created = created.Trim();
    if (notified != null) notified = notified.Trim();
    if (expiration != null) expiration = expiration.Trim();
    try {
        if (!contact_admission_exists(admission)) return resp_bad_request("AddId does not exist");
        if (id != null
            && admissions_db().QueryOne("SELECT id FROM contacts WHERE id=?", "s", id) != 0)
            return resp_conflict("contact id already exists");
        admissions_db().Execute(
            "INSERT INTO contacts(id,AddId,First,Last,Phone,Role,CreateDate,"
            "LastNotification,ExpirationDateTime) VALUES("
            "COALESCE(?,lower(hex(randomblob(8)))),?,?,?,?,?,COALESCE(?," CONTACT_UTC_NOW "),?,?)",
            "sssssssss", id, admission, first, last,
            phone, role, created, notified, expiration);
        dict row = admissions_db().QueryOne(
            "SELECT * FROM contacts WHERE rowid=?", "l", admissions_db().LastInsertRowId());
        return resp_created(row.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpPatch("/api/v1/contacts/{id}")]]
static Response* contacts_update(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid contact id required");
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        return resp_bad_request("JSON object body required");
    String validation = contact_validation_error(req.body, false);
    if (validation != null) return resp_bad_request(validation);
    try {
        dict current = admissions_db().QueryOne("SELECT * FROM contacts WHERE id=?", "s", id);
        if (current == 0) return resp_not_found("contact");
        String admission = sw_string_or(req.body.AddId, (char*)current.AddId).Trim();
        String first = sw_string_or(req.body.First, (char*)current.First).Trim();
        String last = sw_string_or(req.body.Last, (char*)current.Last).Trim();
        String phone = sw_string_or(req.body.Phone, (char*)current.Phone).Trim();
        String role = sw_string_or(req.body.Role, (char*)current.Role).Trim();
        String created = sw_string_or(req.body.CreateDate, (char*)current.CreateDate).Trim();
        String notified = (char*)current.LastNotification;
        String expiration = (char*)current.ExpirationDateTime;
        if ("LastNotification" in req.body)
            notified = sw_string_or(req.body.LastNotification, null);
        if ("ExpirationDateTime" in req.body)
            expiration = sw_string_or(req.body.ExpirationDateTime, null);
        if (notified != null) notified = notified.Trim();
        if (expiration != null) expiration = expiration.Trim();
        if (!contact_admission_exists(admission)) return resp_bad_request("AddId does not exist");
        admissions_db().Execute(
            "UPDATE contacts SET AddId=?,First=?,Last=?,Phone=?,Role=?,CreateDate=?,"
            "LastNotification=?,ExpirationDateTime=? WHERE id=?",
            "sssssssss", admission, first, last, phone,
            role, created, notified, expiration, id);
        return contact_row(id);
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpDelete("/api/v1/contacts/{id}")]]
static Response* contacts_delete(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) return resp_bad_request("valid contact id required");
    try {
        if (admissions_db().Execute("DELETE FROM contacts WHERE id=?", "s", id) == 0)
            return resp_not_found("contact");
        return sw_no_content();
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}
