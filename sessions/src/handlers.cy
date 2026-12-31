#include "store.h"
#include "scoped_auth.h"
#include <stdlib.h>

extern int sessions_verify_user(String username, String password);
extern int session_rebalance();
extern int session_expire_idle();
extern String jwt_create_session(String subject, String session_id, String secret, int lifetime_seconds, bool supervisor);
extern int sessions_user_is_supervisor(String username);
extern int auth_bearer_supervisor(String authorization, String secret);
extern String auth_bearer_subject(String authorization, String secret);
extern String auth_bearer_session_id(String authorization, String secret);
extern long time(long* result);

static dict session_payload_dict(String session_id) {
    dict sid = { "id": session_id };
    dict session = sessions_db().QueryOne(
        "SELECT s.*,u.displayName,u.supervisor FROM sessions s JOIN users u ON u.username=s.username"
        " WHERE s.id=@id", sid);
    if (session == 0) return 0;
    String username = (char*)session.username;
    String status = (char*)session.status;
    bool supervisor = (int)session.supervisor != 0;
    dict u = { "username": username };
    owned auto patients = sessions_db().Query(
        "SELECT a.patientId,a.assignedAt,o.username AS stickyOwner"
        " FROM assignments a LEFT JOIN ownership o ON o.patientId=a.patientId"
        " WHERE a.username=@username ORDER BY a.patientId", u);
    if (status != "active" || supervisor) patients.Clear();
    for (int i = 0; i < patients.Count(); i++) {
        dict patient = patients.Get(i);
        String owner = (char*)patient.stickyOwner;
        bool sticky = owner != null && owner == username;
        patient.sticky = sticky;
        delete patient.stickyOwner;
    }
    String id = (char*)session.id;
    String display_name = (char*)session.displayName;
    String login_at = (char*)session.loginAt;
    String last_activity = (char*)session.lastActivityAt;
    dict body = {
        "sessionId": id,
        "username": username,
        "displayName": display_name,
        "supervisor": supervisor,
        "status": status,
        "loginAt": login_at,
        "lastActivityAt": last_activity,
        "expiresAt": (long)session.expiresAt,
        "patientCount": patients.Count(),
        "patients": patients.ToDict()
    };
    return body;
}

Response* session_payload(String session_id) {
    dict body = session_payload_dict(session_id);
    if (body == 0) throw HttpError.NotFound("session");
    return Results.Ok(body);
}

static dict authenticated_session(Request* req) {
    String authorization = req.header("Authorization");
    String username = auth_bearer_subject(authorization, g_sessions_jwt_secret);
    String session_id = auth_bearer_session_id(authorization, g_sessions_jwt_secret);
    if (username == null || session_id == null) return 0;
    dict p = { "id": session_id, "username": username };
    return sessions_db().QueryOne(
        "SELECT * FROM sessions WHERE id=@id AND username=@username", p);
}

static Response* rebalance_failed() {
    return new Response(502, "Bad Gateway", "{\"error\":\"active admissions unavailable\"}");
}

[[HttpPost("/api/v1/auth/login")]]
static Response* session_login(Request* req) {
    if (req.body == 0 || req.body.Type() != DICT_OBJECT
        || !session_nonempty_string(req.body.username)
        || !session_nonempty_string(req.body.password))
        throw HttpError.BadRequest("username and password are required");
    String username = ((String)(char*)req.body.username).Trim();
    String password = (char*)req.body.password;
    if (!sessions_verify_user(username, password))
        throw HttpError.Unauthorized("invalid credentials");

    String session_id;
    {
        owned Transaction* transaction = sessions_db().Begin();
        dict u = { "username": username };
        sessions_db().Execute(
            "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW
            " WHERE username=@username AND status<>'logged_out'", u);
        dict generated = sessions_db().QueryOne("SELECT lower(hex(randomblob(8))) AS id");
        session_id = (char*)generated.id;
        long expires = time(null) + g_sessions_token_ttl;
        dict ins = { "id": session_id, "username": username, "expires": expires };
        sessions_db().Execute(
            "INSERT INTO sessions(id,username,status,expiresAt)"
            " VALUES(@id,@username,'active',@expires)", ins);
        sessions_db().Execute(
            "UPDATE users SET lastLoginAt=" SESSION_UTC_NOW " WHERE username=@username", u);
        transaction.Commit();
    }
    if (!session_rebalance()) return rebalance_failed();
    bool supervisor = sessions_user_is_supervisor(username) != 0;
    String token = jwt_create_session(username, session_id, g_sessions_jwt_secret, g_sessions_token_ttl, supervisor);
    if (token == null) throw HttpError.Internal("token creation failed");
    dict body = session_payload_dict(session_id);
    if (body == 0) throw HttpError.NotFound("session");
    body.access_token = token;
    body.token_type = "Bearer";
    body.expires_in = g_sessions_token_ttl;
    return Results.Ok(body);
}

[[HttpGet("/api/v1/session")]]
static Response* session_current(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) throw HttpError.NotFound("session");
    String id = (char*)session.id;
    dict p = { "id": id };
    sessions_db().Execute(
        "UPDATE sessions SET lastActivityAt=" SESSION_UTC_NOW " WHERE id=@id", p);
    if (session_expire_idle() > 0 && !session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

[[HttpPost("/api/v1/auth/logout")]]
static Response* session_logout(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) throw HttpError.NotFound("session");
    String id = (char*)session.id;
    String status = (char*)session.status;
    if (status == "logged_out") return session_payload(id);
    dict p = { "id": id };
    sessions_db().Execute(
        "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW " WHERE id=@id", p);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

[[HttpPost("/api/v1/auth/break")]]
static Response* session_break(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) throw HttpError.NotFound("session");
    String id = (char*)session.id;
    String status = (char*)session.status;
    if (status != "active") throw HttpError.Conflict("session is not active");
    dict p = { "id": id };
    sessions_db().Execute(
        "UPDATE sessions SET status='break',breakAt=" SESSION_UTC_NOW " WHERE id=@id", p);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

[[HttpPost("/api/v1/auth/return")]]
static Response* session_return(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) throw HttpError.NotFound("session");
    String id = (char*)session.id;
    String status = (char*)session.status;
    if (status != "break") throw HttpError.Conflict("session is not on break");
    dict p = { "id": id };
    sessions_db().Execute(
        "UPDATE sessions SET status='active',breakAt=NULL,lastActivityAt=" SESSION_UTC_NOW
        " WHERE id=@id", p);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

static bool supervisor_request(Request* req) {
    return scoped_is_supervisor(req.header("Authorization"), g_sessions_jwt_secret) != 0;
}

static String latest_session_id(String username) {
    dict p = { "username": username };
    dict session = sessions_db().QueryOne(
        "SELECT id FROM sessions WHERE username=@username ORDER BY loginAt DESC LIMIT 1", p);
    if (session == 0) return null;
    return (char*)session.id;
}

[[HttpGet("/api/v1/sessions")]]
static Response* sessions_list(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    owned auto users = sessions_db().Query(
        "SELECT u.username,u.displayName,u.supervisor,"
        " COALESCE((SELECT s.status FROM sessions s WHERE s.username=u.username"
        " ORDER BY s.loginAt DESC LIMIT 1),'logged_out') AS status,"
        " CASE WHEN u.supervisor=0 AND COALESCE((SELECT s.status FROM sessions s WHERE s.username=u.username"
        " ORDER BY s.loginAt DESC LIMIT 1),'logged_out')='active'"
        " THEN (SELECT COUNT(*) FROM assignments a WHERE a.username=u.username) ELSE 0 END AS patientCount"
        " FROM users u ORDER BY u.username");
    for (int i = 0; i < users.Count(); i++) {
        dict user = users.Get(i);
        bool supervisor = (int)user.supervisor != 0;
        user.supervisor = supervisor;
    }
    dict body = { "total": users.Count(), "sessions": users.ToDict() };
    return Results.Ok(body);
}

[[HttpGet("/api/v1/sessions/{username}")]]
static Response* sessions_user_roster(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    String username = req.arg("username");
    String session_id = latest_session_id(username);
    if (session_id == null) throw HttpError.NotFound("user session");
    return session_payload(session_id);
}

[[HttpPost("/api/v1/sessions/{username}/break")]]
static Response* sessions_user_break(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    String username = req.arg("username");
    String session_id = latest_session_id(username);
    if (session_id == null) throw HttpError.NotFound("user session");
    dict p = { "id": session_id };
    dict session = sessions_db().QueryOne("SELECT status FROM sessions WHERE id=@id", p);
    String status = (char*)session.status;
    if (status != "active") throw HttpError.Conflict("session is not active");
    sessions_db().Execute(
        "UPDATE sessions SET status='break',breakAt=" SESSION_UTC_NOW " WHERE id=@id", p);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(session_id);
}

[[HttpPost("/api/v1/sessions/{username}/logout")]]
static Response* sessions_user_logout(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    String username = req.arg("username");
    String session_id = latest_session_id(username);
    if (session_id == null) throw HttpError.NotFound("user session");
    dict u = { "username": username };
    sessions_db().Execute(
        "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW
        " WHERE username=@username AND status<>'logged_out'", u);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(session_id);
}
