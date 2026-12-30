#!/usr/bin/env python3
import argparse
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RTSP_LIST = ROOT.parent / "nanogui2" / "safewatch" / "OPEN_RTSP_CAMS.txt"
DEMO_SPEAKER_MAC = "00:00:00:00:01:00"

DEMO_PATIENTS = [
    ("Eleanor", "Vance", "ICU-North 401", "1948-04-12", "female"),
    ("Marcus", "Chen", "ICU-North 402", "1956-08-21", "male"),
    ("Dorothy", "Morales", "ICU-North 404", "1941-11-03", "female"),
    ("Arthur", "Pendelton", "Med-Surg 4B 412", "1950-02-17", "male"),
    ("Hannah", "Okafor", "Med-Surg 4B 415", "1963-06-29", "female"),
    ("Robert", "Kowalski", "Med-Surg 4B 418", "1946-09-08", "male"),
    ("Evelyn", "Takahashi", "Neuro Step-Down 305", "1958-12-14", "female"),
    ("Samuel", "Brooks", "Neuro Step-Down 309", "1952-03-25", "male"),
]


class Api:
    def __init__(self, base_url, username, password):
        self.base_url = base_url.rstrip("/")
        self.token = None
        self.login(username, password)

    def request(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            detail = error.read().decode(errors="replace")
            raise RuntimeError(f"{method} {path}: HTTP {error.code}: {detail}") from error
        except urllib.error.URLError as error:
            raise RuntimeError(f"{method} {path}: {error.reason}") from error

    def login(self, username, password):
        result = self.request("POST", "/api/v1/auth/login", {
            "username": username,
            "password": password,
        })
        if not result.get("supervisor"):
            raise RuntimeError(f"user {username!r} is not a supervisor")
        self.token = result["access_token"]


def read_streams(path):
    streams = []
    with path.open(encoding="utf-8") as source:
        for line in source:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            streams.append(fields[0])
    if not streams:
        raise ValueError(f"no RTSP streams found in {path}")
    return streams


def main():
    parser = argparse.ArgumentParser(
        description="Create/update the SafeWatch speaker, cameras, patients, and admissions."
    )
    parser.add_argument("--server", default=os.getenv("SAFEWATCH_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--username", default=os.getenv("SAFEWATCH_ADMIN_USER", "admin"))
    parser.add_argument("--password", default=os.getenv("SAFEWATCH_ADMIN_PASSWORD", "admin-password"))
    parser.add_argument("--rtsp-list", type=Path, default=DEFAULT_RTSP_LIST)
    parser.add_argument("--sip-server", default=os.getenv("SAFEWATCH_SIP_SERVER", "elprado.local"))
    parser.add_argument("--sip-username", default=os.getenv("SAFEWATCH_SIP_USERNAME", "webrtc_client"))
    parser.add_argument("--sip-password", default=os.getenv("SAFEWATCH_SIP_PASSWORD", "Secret123"))
    parser.add_argument("--sip-extension", default=os.getenv("SAFEWATCH_SIP_EXTENSION", "1001"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    streams = read_streams(args.rtsp_list)
    if len(streams) > len(DEMO_PATIENTS):
        raise ValueError(
            f"{len(streams)} streams supplied but only {len(DEMO_PATIENTS)} demo patients exist"
        )

    if args.dry_run:
        print(f"SIP speaker: {args.sip_username}@{args.sip_server} -> extension {args.sip_extension}")
        for index, (url, patient) in enumerate(zip(streams, DEMO_PATIENTS), 1):
            print(f"{index}: {patient[0]} {patient[1]} ({patient[2]}) -> {url}")
        return

    api = Api(args.server, args.username, args.password)
    cameras = api.request("GET", "/api/v1/cameras?limit=500")["cameras"]
    cameras_by_mac = {camera["mac_address"]: camera for camera in cameras}
    speakers = api.request("GET", "/api/v1/speakers?limit=500")["speakers"]
    speakers_by_mac = {speaker["mac_address"]: speaker for speaker in speakers}
    patients = api.request("GET", "/api/v1/patients?limit=500")["patients"]
    patients_by_epic = {
        patient["externalPtId"]: patient
        for patient in patients
        if patient.get("externalPtId")
    }
    patients_by_name = {
        (patient["First"], patient["Last"]): patient
        for patient in patients
    }
    admissions = api.request("GET", "/api/v1/admissions?limit=500")["admissions"]
    admissions_by_id = {admission["id"]: admission for admission in admissions}

    created = updated = unchanged = 0

    def track(result):
        nonlocal created, updated, unchanged
        if result == "created":
            created += 1
        elif result == "updated":
            updated += 1
        else:
            unchanged += 1

    speaker_values = {
        "ip_address": args.sip_server,
        "username": args.sip_username,
        "password": args.sip_password,
        "sip_extension": args.sip_extension,
        "mac_address": DEMO_SPEAKER_MAC,
    }
    speaker = speakers_by_mac.get(DEMO_SPEAKER_MAC)
    if speaker is None:
        speaker = api.request("POST", "/api/v1/speakers", speaker_values)
        track("created")
    elif any(speaker.get(key) != value for key, value in speaker_values.items()):
        speaker = api.request("PATCH", f"/api/v1/speakers/{speaker['id']}", speaker_values)
        track("updated")
    else:
        track("unchanged")
    print(
        f"SIP speaker {speaker['id']}: {args.sip_username}@{args.sip_server} "
        f"-> extension {args.sip_extension}"
    )

    for index, url in enumerate(streams, 1):
        mac = f"00:00:00:00:00:{index:02d}"
        camera = cameras_by_mac.get(mac)
        if camera is None:
            camera = api.request("POST", "/api/v1/cameras", {
                "rtsp_url": url,
                "username": "",
                "password": "",
                "mac_address": mac,
            })
            track("created")
        elif camera["rtsp_url"] != url:
            camera = api.request("PATCH", f"/api/v1/cameras/{camera['id']}", {
                "rtsp_url": url,
            })
            track("updated")
        else:
            track("unchanged")

        first, last, location, dob, sex = DEMO_PATIENTS[index - 1]
        epic_id = f"SW-DEMO-{index:03d}"
        patient = patients_by_epic.get(epic_id) or patients_by_name.get((first, last))
        patient_values = {
            "First": first,
            "Last": last,
            "DOB": dob,
            "externalPtId": epic_id,
            "sex": sex,
        }
        if patient is None:
            patient = api.request("POST", "/api/v1/patients", patient_values)
            track("created")
        elif any(patient.get(key) != value for key, value in patient_values.items()):
            patient = api.request("PATCH", f"/api/v1/patients/{patient['id']}", patient_values)
            track("updated")
        else:
            track("unchanged")

        admission_id = f"CLIENT-{index:02d}"
        admission_values = {
            "id": admission_id,
            "patientId": patient["id"],
            "CSN": f"CSN-{index}",
            "Location": location,
            "DeviceId": str(camera["id"]),
            "Note": "Fall-risk visual monitoring.",
            "Active": True,
        }
        existing = admissions_by_id.get(admission_id)
        if existing is None:
            api.request("POST", "/api/v1/admissions", admission_values)
            track("created")
        else:
            changed = any(existing.get(key) != value for key, value in admission_values.items())
            if changed:
                api.request("PATCH", f"/api/v1/admissions/{admission_id}", admission_values)
                track("updated")
            else:
                track("unchanged")
        print(f"{admission_id}: {first} {last} -> camera {camera['id']} ({url})")

    print(f"\nComplete: {created} created, {updated} updated, {unchanged} unchanged")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(f"seed failed: {error}", file=sys.stderr)
        sys.exit(1)
