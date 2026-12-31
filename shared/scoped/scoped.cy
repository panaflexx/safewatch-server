#include "scoped_auth.h"
#include "httpclient.h"

extern String auth_bearer_subject(String authorization, String secret);
extern int auth_bearer_supervisor(String authorization, String secret);

int scoped_is_supervisor(String authorization, String secret) {
    String subject = auth_bearer_subject(authorization, secret);
    if (subject != null
        && (subject == "safewatch-admin" || subject == "safewatch-session-service")) return 1;
    return auth_bearer_supervisor(authorization, secret);
}

dict scoped_assignments(String authorization, String sessions_url) {
    if (authorization == null || sessions_url == null) return 0;
    auto headers = List<String>();
    headers.Add("Authorization: " + authorization);
    headers.Add("Connection: close");
    owned HttpResponse* response = Http.Get(sessions_url + "/api/v1/session", &headers);
    if (!response.Ok()) return 0;
    dict body = response.AsDict();
    if (body == 0 || body.Type() != DICT_OBJECT || body.patients.Type() != DICT_ARRAY)
        return 0;
    return body.patients;
}

int scoped_has_admission(dict assignments, String admission_id) {
    if (assignments == 0 || assignments.Type() != DICT_ARRAY || admission_id == null)
        return 0;
    for (dict assignment in assignments) {
        if (assignment.patientId.Type() != DICT_STRING) continue;
        String assigned = (char*)assignment.patientId;
        if (assigned == admission_id) return 1;
    }
    return 0;
}

Response* scoped_forbidden() {
    return new Response(403, "Forbidden", "{\"error\":\"supervisor access required\"}");
}
