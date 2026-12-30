#ifndef SAFEWATCH_SCOPED_AUTH_H
#define SAFEWATCH_SCOPED_AUTH_H

#include "httpserve.h"
#include "dict_types.h"

int scoped_is_supervisor(String authorization, String secret);
dict scoped_assignments(String authorization, String sessions_url);
int scoped_has_admission(dict assignments, String admission_id);
Response* scoped_forbidden();

#endif
