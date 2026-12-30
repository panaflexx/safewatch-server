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

Response* session_payload(String session_id) {
    owned auto sessions = g_sessions_db.Query(
        "SELECT s.*,u.displayName,u.supervisor FROM sessions s JOIN users u ON u.username=s.username"
        " WHERE s.id=?", "s", (char*)session_id);
    if (sessions.Count() == 0) return resp_not_found("session");
    dict session = sessions.Get(0);
    String username = (char*)session.username;
    String status = (char*)session.status;
    bool supervisor = (int)session.supervisor != 0;
    owned auto patients = g_sessions_db.Query(
        "SELECT a.patientId,a.assignedAt,o.username AS stickyOwner"
        " FROM assignments a LEFT JOIN ownership o ON o.patientId=a.patientId"
        " WHERE a.username=? ORDER BY a.patientId", "s", (char*)username);
    if (status != "active" || supervisor) patients.Clear();
    for (int i = 0; i < patients.Count(); i++) {
        dict patient = patients.Get(i);
        String owner = (char*)patient.stickyOwner;
        bool sticky = (char*)owner != NULL && owner == username;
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
    return resp_ok(body.Json());
}

static dict authenticated_session(Request* req) {
    String authorization = req->header("Authorization");
    String username = auth_bearer_subject(authorization, g_sessions_jwt_secret);
    String session_id = auth_bearer_session_id(authorization, g_sessions_jwt_secret);
    if ((char*)username == NULL || (char*)session_id == NULL) return 0;
    return g_sessions_db.QueryOne(
        "SELECT * FROM sessions WHERE id=? AND username=?",
        "ss", (char*)session_id, (char*)username);
}

static Response* rebalance_failed() {
    return new Response(502, "Bad Gateway", "{\"error\":\"active admissions unavailable\"}");
}

[[HttpPost("/api/v1/auth/login")]]
static Response* session_login(Request* req) {
    if (req->body == 0 || req->body.Type() != DICT_OBJECT
        || !session_nonempty_string(req->body.username)
        || !session_nonempty_string(req->body.password))
        return resp_bad_request("username and password are required");
    String username = ((String)(char*)req->body.username).Trim();
    String password = (char*)req->body.password;
    if (!sessions_verify_user(username, password))
        return new Response(401, "Unauthorized", "{\"error\":\"invalid credentials\"}");

    String session_id;
    try {
        owned Transaction* transaction = g_sessions_db.Begin();
        g_sessions_db.Execute(
            "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW
            " WHERE username=? AND status<>'logged_out'", "s", (char*)username);
        dict generated = g_sessions_db.QueryOne("SELECT lower(hex(randomblob(8))) AS id");
        session_id = (char*)generated.id;
        long expires = time(NULL) + g_sessions_token_ttl;
        g_sessions_db.Execute(
            "INSERT INTO sessions(id,username,status,expiresAt) VALUES(?,?,'active',?)",
            "ssl", (char*)session_id, (char*)username, expires);
        g_sessions_db.Execute(
            "UPDATE users SET lastLoginAt=" SESSION_UTC_NOW " WHERE username=?",
            "s", (char*)username);
        transaction.Commit();
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
    if (!session_rebalance()) return rebalance_failed();
    bool supervisor = sessions_user_is_supervisor(username) != 0;
    String token = jwt_create_session(username, session_id, g_sessions_jwt_secret, g_sessions_token_ttl, supervisor);
    if ((char*)token == NULL) return resp_500("token creation failed");
    owned Response* payload = session_payload(session_id);
    dict body = json(payload.body);
    body.access_token = token;
    body.token_type = "Bearer";
    body.expires_in = g_sessions_token_ttl;
    return resp_ok(body.Json());
}

[[HttpGet("/api/v1/session")]]
static Response* session_current(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) return resp_not_found("session");
    String id = (char*)session.id;
    g_sessions_db.Execute(
        "UPDATE sessions SET lastActivityAt=" SESSION_UTC_NOW " WHERE id=?", "s", (char*)id);
    if (session_expire_idle() > 0 && !session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

[[HttpPost("/api/v1/auth/logout")]]
static Response* session_logout(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) return resp_not_found("session");
    String id = (char*)session.id;
    String status = (char*)session.status;
    if (status == "logged_out") return session_payload(id);
    g_sessions_db.Execute(
        "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW
        " WHERE id=?", "s", (char*)id);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

[[HttpPost("/api/v1/auth/break")]]
static Response* session_break(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) return resp_not_found("session");
    String id = (char*)session.id;
    String status = (char*)session.status;
    if (status != "active") return resp_conflict("session is not active");
    g_sessions_db.Execute(
        "UPDATE sessions SET status='break',breakAt=" SESSION_UTC_NOW " WHERE id=?",
        "s", (char*)id);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

[[HttpPost("/api/v1/auth/return")]]
static Response* session_return(Request* req) {
    dict session = authenticated_session(req);
    if (session == 0) return resp_not_found("session");
    String id = (char*)session.id;
    String status = (char*)session.status;
    if (status != "break") return resp_conflict("session is not on break");
    g_sessions_db.Execute(
        "UPDATE sessions SET status='active',breakAt=NULL,lastActivityAt=" SESSION_UTC_NOW
        " WHERE id=?", "s", (char*)id);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(id);
}

static int supervisor_request(Request* req) {
    return scoped_is_supervisor(req->header("Authorization"), g_sessions_jwt_secret);
}

static String latest_session_id(String username) {
    dict session = g_sessions_db.QueryOne(
        "SELECT id FROM sessions WHERE username=? ORDER BY loginAt DESC LIMIT 1",
        "s", (char*)username);
    if (session == 0) return NULL;
    return (char*)session.id;
}

[[HttpGet("/api/v1/sessions")]]
static Response* sessions_list(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    try {
        owned auto users = g_sessions_db.Query(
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
        return resp_ok(body.Json());
    } catch (SqliteError e) {
        return resp_500("database operation failed");
    }
}

[[HttpGet("/api/v1/sessions/{username}")]]
static Response* sessions_user_roster(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    String username = req->arg("username");
    String session_id = latest_session_id(username);
    if ((char*)session_id == NULL) return resp_not_found("user session");
    return session_payload(session_id);
}

[[HttpPost("/api/v1/sessions/{username}/break")]]
static Response* sessions_user_break(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    String username = req->arg("username");
    String session_id = latest_session_id(username);
    if ((char*)session_id == NULL) return resp_not_found("user session");
    dict session = g_sessions_db.QueryOne(
        "SELECT status FROM sessions WHERE id=?", "s", (char*)session_id);
    String status = (char*)session.status;
    if (status != "active") return resp_conflict("session is not active");
    g_sessions_db.Execute(
        "UPDATE sessions SET status='break',breakAt=" SESSION_UTC_NOW " WHERE id=?",
        "s", (char*)session_id);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(session_id);
}

[[HttpPost("/api/v1/sessions/{username}/logout")]]
static Response* sessions_user_logout(Request* req) {
    if (!supervisor_request(req)) return scoped_forbidden();
    String username = req->arg("username");
    String session_id = latest_session_id(username);
    if ((char*)session_id == NULL) return resp_not_found("user session");
    g_sessions_db.Execute(
        "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW
        " WHERE username=? AND status<>'logged_out'", "s", (char*)username);
    if (!session_rebalance()) return rebalance_failed();
    return session_payload(session_id);
}
