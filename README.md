# SafeWatch Server

SafeWatch Server provides the HTTP APIs used by the SafeWatch falls-prevention desktop client. It is written in Classyc and built with cyborg.

The system has four processes:

| Service | Default port | Responsibility |
| --- | ---: | --- |
| Gateway | 8080 | Public HTTP API, authentication boundary, and routing |
| Devices | 8081 | RTSP cameras and SIP speakers |
| Admissions | 8082 | Patients, admissions, and contacts |
| Sessions | 8083 | Local users, JWT login, breaks, and roster assignment |

Only the gateway needs to be exposed to clients. The other services communicate over the private Docker network or loopback in a native setup.

## Repository layout

The Docker build expects `classyc` and `safewatch-server` to be sibling directories:

```text
src/
├── classyc/
└── safewatch-server/
```

Clone both repositories from the same parent directory:

```bash
git clone git@github.com:panaflexx/classyc.git
git clone git@github.com:panaflexx/safewatch-server.git
cd safewatch-server
```

## Docker quick start

Requirements: Docker with the Compose plugin and Python 3 for key generation and demo seeding.

1. Create the local environment file:

   ```bash
   cp .env.example .env
   ./gen-keys.sh
   ```

   Replace `SAFEWATCH_JWT_SECRET` and `SAFEWATCH_API_KEY` in `.env` with the two generated values. The JWT secret must contain at least 32 bytes and the API key at least 16 bytes. Keep `.env` out of version control.

2. Build and start the services:

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

3. Check every service through the gateway:

   ```bash
   curl --fail http://127.0.0.1:8080/health
   ```

4. Seed the demo speaker, cameras, patients, and admissions:

   ```bash
   python3 scripts/seed_demo.py --dry-run
   python3 scripts/seed_demo.py
   ```

   The script defaults to `../nanogui2/safewatch/OPEN_RTSP_CAMS.txt`. If the file is elsewhere, pass it explicitly:

   ```bash
   python3 scripts/seed_demo.py --rtsp-list /path/to/OPEN_RTSP_CAMS.txt
   ```

   The seed uses `admin` / `admin-password` by default. Override the gateway and login when needed:

   ```bash
   python3 scripts/seed_demo.py \
     --server http://127.0.0.1:8080 \
     --username admin \
     --password 'replace-me'
   ```

Useful commands:

```bash
docker compose logs -f
docker compose logs -f devices sessions
docker compose restart
docker compose down
```

`docker compose down` preserves the database volume. The databases live under `/data/data/` inside the containers, in the `safewatch-data` named volume.

## Configuration

### Environment variables

Docker Compose reads `.env` in this directory. The main settings are:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SAFEWATCH_JWT_SECRET` | required | Shared JWT signing secret for all services |
| `SAFEWATCH_API_KEY` | required | API key for the machine-to-machine token endpoint |
| `SAFEWATCH_PORT` | `8080` | Host port published for the gateway |
| `SAFEWATCH_JWT_TTL` | `3600` | JWT lifetime in seconds; allowed range is 300–86400 |
| `SAFEWATCH_SESSION_IDLE_TIMEOUT` | `45` | Session inactivity timeout in seconds; allowed range is 15–300 |
| `SAFEWATCH_DEVICES_URL` | `http://devices:8081` in Docker | Gateway upstream for devices |
| `SAFEWATCH_ADMISSIONS_URL` | `http://admissions:8082` in Docker | Gateway upstream for admissions |
| `SAFEWATCH_SESSIONS_URL` | `http://sessions:8083` in Docker | Gateway and admissions upstream for sessions |
| `SAFEWATCH_LOCAL_USERS_FILE` | `/app/sessions/local-users.json` in Docker | Local login database |

Native database paths can be changed with `SAFEWATCH_DEVICES_DB`, `SAFEWATCH_ADMISSIONS_DB`, and `SAFEWATCH_SESSIONS_DB`. They default to `data/devices.db`, `data/admissions.db`, and `data/sessions.db` relative to each process's working directory.

### Users and authentication

`sessions/local-users.json` defines local test users. Each entry has a username, display name, password, and supervisor flag. The included accounts are `admin`, `tesla`, `albert`, `isaac`, and `sagan`; the administrator password is `admin-password`, and the other passwords follow the `<username>-password` pattern. Replace these test credentials before a real deployment.

After changing the user file, restart the sessions service. Rebuild the Docker image or mount an updated file when running in Docker.

The desktop client logs in through:

```text
POST /api/v1/auth/login
```

That endpoint returns a JWT for subsequent API calls. Other API routes require:

```text
Authorization: Bearer <token>
```

For machine-to-machine access, exchange the configured API key for a JWT:

```bash
set -a
. ./.env
set +a

curl --fail -X POST http://127.0.0.1:8080/api/v1/auth/token \
  -H "X-API-Key: $SAFEWATCH_API_KEY"
```

The response contains `access_token`, `token_type`, and `expires_in`.

Supervisor accounts can view other users' rosters and perform administrative session operations. Normal users receive only their assigned active roster.

### Cameras and admissions

Each camera stores an RTSP URL, optional credentials, and a unique MAC address. Each admission references a patient and a camera through `DeviceId`. The demo seed creates one patient/admission per RTSP stream and preserves the associations on subsequent runs.

Use the devices and admissions APIs to manage these records through the gateway:

```text
/api/v1/devices
/api/v1/cameras
/api/v1/speakers
/api/v1/patients
/api/v1/admissions
/api/v1/contacts
```

### SIP speakers

A speaker record stores:

- `ip_address`: SIP server IP address or DNS hostname; despite the field name, values such as `elprado.local` are supported.
- `username` and `password`: SIP account used by the desktop client.
- `sip_extension`: destination dialed when the user presses Talk.
- `mac_address`: unique speaker identifier.

The demo seed creates or updates speaker 1 with these defaults:

```text
Server:    elprado.local
Username:  webrtc_client
Password:  Secret123
Extension: 1001
```

Override them during seeding:

```bash
python3 scripts/seed_demo.py \
  --sip-server sip.example.com \
  --sip-username webrtc_client \
  --sip-password 'replace-me' \
  --sip-extension 1001
```

The client obtains its runtime configuration from:

```text
GET /api/v1/speakers/{id}/config
```

The endpoint currently supplies WSS on port `8089`, WebSocket path `/ws`, Opus audio, and DTLS-SRTP encryption. Asterisk must expose the WSS transport, permit Opus on the endpoint, and route the configured extension in its dialplan.

`SAFEWATCH_SIP_SERVER` sets the fallback server when a speaker has an empty `ip_address`. `SAFEWATCH_SIP_VERIFY_SERVER=1` enables TLS server-certificate verification; use a certificate valid for the configured hostname in that mode.

### Desktop client

Point the SafeWatch desktop client's TOML configuration at the gateway:

```toml
[server]
url = "http://127.0.0.1:8080"
timeout_seconds = 8

[client]
refresh_seconds = 10
rtsp_list_path = "OPEN_RTSP_CAMS.txt"
```

The client signs in with a local user and receives its roster and SIP configuration from the server.

## Native build and run

Docker is the simplest deployment path. For development without Docker, install a C/C++ compiler, CMake, pkg-config, SQLite development headers, OpenSSL development headers, and Python 3. On Debian/Ubuntu:

```bash
sudo apt install build-essential cmake pkg-config libsqlite3-dev libssl-dev python3
```

Build Classyc and cyborg from the sibling checkout:

```bash
cmake -S ../classyc -B ../classyc/build \
  -DCMAKE_BUILD_TYPE=Release \
  -DCLASSYC_BUILD_CYBORG=ON
cmake --build ../classyc/build --target classyc cyborg b2obj -j2
```

Build the four SafeWatch services from this directory:

```bash
../classyc/build/bin/cyborg build --release -p devices/cyproj.toml
../classyc/build/bin/cyborg build --release -p admissions/cyproj.toml
../classyc/build/bin/cyborg build --release -p sessions/cyproj.toml
../classyc/build/bin/cyborg build --release -p cyproj.toml
```

The executables are written to:

```text
build/release/safewatch-gateway
devices/build/release/safewatch-devices
admissions/build/release/safewatch-admissions
sessions/build/release/safewatch-sessions
```

Prepare the environment in each terminal that runs a service:

```bash
cd /path/to/safewatch-server
set -a
. ./.env
set +a
export SAFEWATCH_LOCAL_USERS_FILE="$PWD/sessions/local-users.json"
```

Start the services from the repository root, in separate terminals:

```bash
./devices/build/release/safewatch-devices
./admissions/build/release/safewatch-admissions
./sessions/build/release/safewatch-sessions
PORT="${SAFEWATCH_PORT:-8080}" ./build/release/safewatch-gateway
```

The native defaults route the gateway to `127.0.0.1:8081`, `127.0.0.1:8082`, and `127.0.0.1:8083`. Check the system with:

```bash
curl --fail http://127.0.0.1:8080/health
python3 scripts/seed_demo.py
```
