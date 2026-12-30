#include "scoped_auth.h"
#include "httpclient.h"

extern String auth_bearer_subject(String authorization, String secret);
extern int auth_bearer_supervisor(String authorization, String secret);

int scoped_is_supervisor(String authorization, String secret) {
    String subject = auth_bearer_subject(authorization, secret);
    if ((char*)subject != NULL
        && (subject == "safewatch-admin" || subject == "safewatch-session-service")) return 1;
    return auth_bearer_supervisor(authorization, secret);
}

dict scoped_assignments(String authorization, String sessions_url) {
    if ((char*)authorization == NULL || (char*)sessions_url == NULL) return 0;
    owned auto headers = new List<String>();
    headers.Add("Authorization: " + authorization);
    headers.Add("Connection: close");
    owned HttpResponse* response = Http.Get(sessions_url + "/api/v1/session", headers);
    if (!response.Ok()) return 0;
    dict body = response.AsDict();
    if (body == 0 || body.Type() != DICT_OBJECT || body.patients.Type() != DICT_ARRAY)
        return 0;
    return body.patients;
}

int scoped_has_admission(dict assignments, String admission_id) {
    if (assignments == 0 || assignments.Type() != DICT_ARRAY || (char*)admission_id == NULL)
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
