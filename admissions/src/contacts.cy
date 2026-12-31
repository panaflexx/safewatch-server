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
    dict p = { "id": id };
    return admissions_db().QueryOne("SELECT id FROM admissions WHERE id=@id", p) != 0;
}

static Response* contact_row(String id) {
    dict p = { "id": id };
    dict row = admissions_db().QueryOne("SELECT * FROM contacts WHERE id=@id", p);
    if (row == 0) throw HttpError.NotFound("contact");
    return Results.Ok(row);
}

[[HttpGet("/api/v1/contacts")]]
static Response* contacts_list(Request* req) {
    int limit = req.argInt("limit");
    int offset = req.argInt("offset");
    if (limit <= 0 || limit > 500) limit = 100;
    if (offset < 0) offset = 0;
    String admission = req.arg("AddId") ?? "";
    String role = req.arg("Role") ?? "";
    dict p = { "admission": admission, "role": role, "limit": limit, "offset": offset };
    owned auto rows = admissions_db().Query(
        "SELECT * FROM contacts WHERE (@admission='' OR AddId=@admission)"
        " AND (@role='' OR Role=@role) ORDER BY Last,First,id LIMIT @limit OFFSET @offset", p);
    dict count = admissions_db().QueryOne(
        "SELECT COUNT(*) AS count FROM contacts WHERE (@admission='' OR AddId=@admission)"
        " AND (@role='' OR Role=@role)", p);
    dict body = { "total": (int)count.count, "contacts": rows.ToDict() };
    return Results.Ok(body);
}

[[HttpGet("/api/v1/admissions/{id}/contacts")]]
static Response* admission_contacts_list(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) throw HttpError.BadRequest("valid admission id required");
    if (!contact_admission_exists(id)) throw HttpError.NotFound("admission");
    dict p = { "id": id };
    owned auto rows = admissions_db().Query(
        "SELECT * FROM contacts WHERE AddId=@id ORDER BY Last,First,id", p);
    dict body = { "total": rows.Count(), "contacts": rows.ToDict() };
    return Results.Ok(body);
}

[[HttpGet("/api/v1/contacts/{id}")]]
static Response* contacts_get(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) throw HttpError.BadRequest("valid contact id required");
    return contact_row(id);
}

[[HttpPost("/api/v1/contacts")]]
static Response* contacts_create(Request* req) {
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        throw HttpError.BadRequest("JSON object body required");
    String validation = contact_validation_error(req.body, true);
    if (validation != null) throw HttpError.BadRequest(validation);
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

    if (!contact_admission_exists(admission)) throw HttpError.BadRequest("AddId does not exist");
    dict p = {
        "id": id, "admission": admission, "first": first, "last": last,
        "phone": phone, "role": role, "created": created,
        "notified": notified, "expiration": expiration
    };
    if (id != null
        && admissions_db().QueryOne("SELECT id FROM contacts WHERE id=@id", p) != 0)
        throw HttpError.Conflict("contact id already exists");
    admissions_db().Execute(
        "INSERT INTO contacts(id,AddId,First,Last,Phone,Role,CreateDate,"
        "LastNotification,ExpirationDateTime) VALUES("
        "COALESCE(@id,lower(hex(randomblob(8)))),@admission,@first,@last,@phone,@role,"
        "COALESCE(@created," CONTACT_UTC_NOW "),@notified,@expiration)", p);
    dict qrow = { "rowid": (long)admissions_db().LastInsertRowId() };
    dict row = admissions_db().QueryOne("SELECT * FROM contacts WHERE rowid=@rowid", qrow);
    return Results.Created(row);
}

[[HttpPatch("/api/v1/contacts/{id}")]]
static Response* contacts_update(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) throw HttpError.BadRequest("valid contact id required");
    if (req.body == 0 || req.body.Type() != DICT_OBJECT)
        throw HttpError.BadRequest("JSON object body required");
    String validation = contact_validation_error(req.body, false);
    if (validation != null) throw HttpError.BadRequest(validation);

    dict qid = { "id": id };
    dict current = admissions_db().QueryOne("SELECT * FROM contacts WHERE id=@id", qid);
    if (current == 0) throw HttpError.NotFound("contact");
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
    if (!contact_admission_exists(admission)) throw HttpError.BadRequest("AddId does not exist");

    dict p = {
        "id": id, "admission": admission, "first": first, "last": last,
        "phone": phone, "role": role, "created": created,
        "notified": notified, "expiration": expiration
    };
    admissions_db().Execute(
        "UPDATE contacts SET AddId=@admission,First=@first,Last=@last,Phone=@phone,"
        "Role=@role,CreateDate=@created,LastNotification=@notified,"
        "ExpirationDateTime=@expiration WHERE id=@id", p);
    return contact_row(id);
}

[[HttpDelete("/api/v1/contacts/{id}")]]
static Response* contacts_delete(Request* req) {
    String id = req.arg("id");
    if (!sw_id_ok(id)) throw HttpError.BadRequest("valid contact id required");
    dict p = { "id": id };
    if (admissions_db().Execute("DELETE FROM contacts WHERE id=@id", p) == 0)
        throw HttpError.NotFound("contact");
    return Results.NoContent();
}
