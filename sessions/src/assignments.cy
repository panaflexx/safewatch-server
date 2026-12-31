#include "store.h"
#include "httpclient.h"

extern String jwt_create(String subject, String secret, int lifetime_seconds);

static bool patient_in_list(List<String>* patients, String patient_id) {
    for (String id in patients)
        if (id == patient_id) return true;
    return false;
}

static bool load_active_patients(List<String>* patients) {
    String service_token = jwt_create("safewatch-session-service", g_sessions_jwt_secret, 300);
    if (service_token == null) return false;
    auto headers = List<String>();
    headers.Add("Authorization: Bearer " + service_token);
    headers.Add("Connection: close");
    int offset = 0;
    int total = 0;
    do {
        String url = g_sessions_admissions_url
            + f"/api/v1/admissions?Active=true&limit=500&offset={offset}";
        owned HttpResponse* response = Http.Get(url, &headers);
        if (!response.Ok()) return false;
        dict body = response.AsDict();
        if (body == 0 || body.Type() != DICT_OBJECT || body.admissions.Type() != DICT_ARRAY)
            return false;
        total = (int)body.total;
        int count = 0;
        for (dict admission in body.admissions) {
            if (admission.id.Type() == DICT_STRING) {
                patients.Add((char*)admission.id);
                count++;
            }
        }
        if (count == 0) break;
        offset += count;
    } while (offset < total);
    return true;
}

static int user_load(String username) {
    dict row = sessions_db().QueryOne(
        "SELECT COUNT(*) AS count FROM assignments WHERE username=?", "s", username);
    return (int)row.count;
}

static bool user_available(String username) {
    dict row = sessions_db().QueryOne(
        "SELECT 1 AS available FROM sessions s JOIN users u ON u.username=s.username"
        " WHERE s.username=? AND s.status='active' AND u.Active=1 AND u.supervisor=0"
        " AND s.expiresAt>strftime('%s','now') LIMIT 1", "s", username);
    return row != 0;
}

int session_expire_idle() {
    try {
        return sessions_db().Execute(
            "UPDATE sessions SET status='logged_out',logoutAt=" SESSION_UTC_NOW
            " WHERE status='active' AND CAST(strftime('%s',lastActivityAt) AS INTEGER)"
            " < CAST(strftime('%s','now') AS INTEGER)-?",
            "i", g_sessions_idle_timeout);
    } catch (SqliteError e) {
        return 0;
    }
}

int session_rebalance() {
    session_expire_idle();
    auto patients = List<String>();
    if (!load_active_patients(&patients)) return 0;
    try {
        owned Transaction* transaction = sessions_db().Begin();
        owned auto assigned = sessions_db().Query("SELECT patientId FROM assignments");
        for (auto row in assigned) {
            String patient = (char*)row.patientId;
            if (!patient_in_list(&patients, patient))
                sessions_db().Execute("DELETE FROM assignments WHERE patientId=?", "s", patient);
        }
        owned auto owners = sessions_db().Query("SELECT patientId FROM ownership");
        for (auto row in owners) {
            String patient = (char*)row.patientId;
            if (!patient_in_list(&patients, patient))
                sessions_db().Execute("DELETE FROM ownership WHERE patientId=?", "s", patient);
        }
        for (String patient in patients)
            sessions_db().Execute(
                "INSERT OR IGNORE INTO assignments(patientId,username) VALUES(?,NULL)",
                "s", patient);

        owned auto available = sessions_db().Query(
            "SELECT DISTINCT s.username FROM sessions s"
            " JOIN users u ON u.username=s.username AND u.Active=1 AND u.supervisor=0"
            " WHERE s.status='active' AND s.expiresAt>strftime('%s','now')"
            " ORDER BY s.username");
        if (available.Count() == 0) {
            sessions_db().Execute("UPDATE assignments SET username=NULL");
            transaction.Commit();
            return 1;
        }
        sessions_db().Execute(
            "UPDATE assignments SET username=NULL WHERE username IS NOT NULL"
            " AND username NOT IN (SELECT s.username FROM sessions s"
            " JOIN users u ON u.username=s.username AND u.Active=1 AND u.supervisor=0"
            " WHERE s.status='active' AND s.expiresAt>strftime('%s','now'))");

        int capacity = (patients.Count() + available.Count() - 1) / available.Count();
        for (auto user in available) {
            String username = (char*)user.username;
            int excess = user_load(username) - capacity;
            if (excess <= 0) continue;
            owned auto current = sessions_db().Query(
                "SELECT a.patientId,a.username FROM assignments a"
                " LEFT JOIN ownership o ON o.patientId=a.patientId"
                " WHERE a.username=?"
                " ORDER BY CASE WHEN o.username=a.username THEN 1 ELSE 0 END,a.assignedAt DESC",
                "s", username);
            for (int i = 0; i < excess; i++) {
                String patient = (char*)current.Get(i).patientId;
                sessions_db().Execute(
                    "UPDATE assignments SET username=NULL WHERE patientId=?", "s", patient);
            }
        }

        for (auto user in available) {
            String username = (char*)user.username;
            int load = user_load(username);
            if (load >= capacity) continue;
            owned auto sticky = sessions_db().Query(
                "SELECT patientId FROM ownership WHERE username=? ORDER BY updatedAt,patientId",
                "s", username);
            for (auto patient in sticky) {
                if (load >= capacity) break;
                String patient_id = (char*)patient.patientId;
                dict current = sessions_db().QueryOne(
                    "SELECT username FROM assignments WHERE patientId=?", "s", patient_id);
                String current_user = (char*)current.username;
                if (current_user != null && current_user == username) continue;
                sessions_db().Execute(
                    "UPDATE assignments SET username=?,assignedAt=" SESSION_UTC_NOW
                    " WHERE patientId=?", "ss", username, patient_id);
                load++;
            }
        }

        owned auto unassigned = sessions_db().Query(
            "SELECT patientId FROM assignments WHERE username IS NULL ORDER BY patientId");
        for (auto patient in unassigned) {
            String patient_id = (char*)patient.patientId;
            String chosen;
            int lowest = capacity + 1;
            for (auto user in available) {
                String username = (char*)user.username;
                int load = user_load(username);
                if (load < lowest) {
                    lowest = load;
                    chosen = username;
                }
            }
            if (chosen == null || lowest >= capacity) continue;
            sessions_db().Execute(
                "UPDATE assignments SET username=?,assignedAt=" SESSION_UTC_NOW
                " WHERE patientId=?", "ss", chosen, patient_id);
            dict owner = sessions_db().QueryOne(
                "SELECT username FROM ownership WHERE patientId=?", "s", patient_id);
            if (owner == 0) {
                sessions_db().Execute(
                    "INSERT INTO ownership(patientId,username) VALUES(?,?)",
                    "ss", patient_id, chosen);
            } else {
                String owner_name = (char*)owner.username;
                if (owner_name != chosen && user_available(owner_name))
                    sessions_db().Execute(
                        "UPDATE ownership SET username=?,updatedAt=" SESSION_UTC_NOW
                        " WHERE patientId=?", "ss", chosen, patient_id);
            }
        }
        transaction.Commit();
        return 1;
    } catch (SqliteError e) {
        return 0;
    }
}
