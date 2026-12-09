# Docker networking: letting the ZAP container reach the target

Inside the container `localhost`/`127.0.0.1` is the container itself. ZAP's docs say loopback cannot
be used to reach an app on the host OS from inside a container. Pick by platform:

| Where the app runs | Platform | Use in `zap.yaml` | Notes |
|---|---|---|---|
| on the host | Docker Desktop (Mac/Windows) | `http://host.docker.internal:PORT` | built in; `run-scan.sh` refuses plain `localhost` here and tells you to switch |
| on the host | Linux | `http://localhost:PORT` (script adds `--network host`) or `host.docker.internal` (script adds `--add-host=host.docker.internal:host-gateway`) | `--network host` is not available on Docker Desktop for Mac |
| in docker-compose / another container | any | the service name, e.g. `http://web:3000`, plus `--network <compose_project>_default` | `run-scan.sh --network NAME --allow web` (host `web` is not loopback, so allow it explicitly, only if the user named it). The reachability pre-check is skipped when `--network` is used |
| Linux, docker0 bridge | Linux | bridge IP from `ip -f inet -o addr show docker0 \| awk '{print $4}' \| cut -d/ -f1` | the approach ZAP's docs describe; needs `--allow <ip>` |

Provenance: the loopback restriction, the docker0 approach and the shared-network approach are from the
ZAP docs. `host.docker.internal` and `--network host` are standard Docker features that the ZAP docs do
not mention.

## Gotchas
- The app must listen on `0.0.0.0` (not only `127.0.0.1`) to be reachable from the container on Linux
  bridge networking. With Docker Desktop, host-loopback listeners are reachable via `host.docker.internal`.
- Scheme/port in `urls` and `includePaths` must match exactly what the app serves.
- The scope check treats `host.docker.internal` as local. Other hostnames need `zap-scope.allow` or
  `--allow`. Private IPs/`.local` names are NOT auto-allowed on purpose.
- Output files are written by the container into the mounted dir; `run-scan.sh` makes `zap-out/`
  world-writable so that works with any container UID.
- ZAP's API/daemon mode (not used here) must never be exposed beyond localhost.

## Memory (observed)
Active scans with default threads plus the ajax spider's browser OOM-killed the container (exit 137, no report) on an 8 GB Docker VM with 12 CPUs. With `numberOfBrowsers: 1` and `threadPerHost: 2` the same scan peaked near 2.6 GB. Set `ZAP_MEMORY=6g` to cap the container so it cannot take down the Docker VM. Exit 137 means out of memory: lower threads, not the gate.
